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

"""Config and data migrations, run by ``defenseclaw migrate``.

The installer runs ``defenseclaw migrate`` from the version it just installed,
after stopping the gateway, so migrations always execute the new release's
code. Three kinds of steps exist:

* ``CONFIG_MIGRATIONS`` moves ``config.yaml`` from ``config_version`` N to
  N+1. New keys need only the schema entry and loader defaults; renames and
  removals need a step (see "Changing the config schema" in
  docs/RELEASE_RUNBOOK.md for everything a version bump touches).
* ``MIGRATIONS`` is the frozen 0.x chain. It imports installs older than the
  0.8.5 schema-v8 hard cut and never grows.
* The connector roster step (``_migrate_connector_roster``) moves the retired
  Desktop connector ID to ``devin`` and drops connectors this release does not
  ship. It has no ``config_version``: it runs whenever ``config.yaml`` still
  names such a connector.
* Release-specific steps use the installer's ``--from-version`` when a prior
  release wrote a value without recording whether an operator chose it.

Every step is idempotent and writes through temp-file-and-rename.
"""

from __future__ import annotations

import copy
import hashlib
import json
import os
import re
import secrets
import shutil
import stat
import subprocess
import tempfile
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

import click
import yaml

from defenseclaw import legacy_connector, removed_connectors, ux
from defenseclaw.box_rollback_preflight import box_state_root, needs_box_preflight
from defenseclaw.file_lock import locked_file_update
from defenseclaw.file_permissions import (
    copy_windows_dacl,
    delete_file_durable,
    replace_file_durable,
    serialize_dotenv,
    set_file_mode,
)

if TYPE_CHECKING:
    from defenseclaw.observability.v8_migration import V8MigrationResult

_MAX_OBSERVABILITY_V8_UPGRADE_FILE_BYTES = 4 * 1024 * 1024
_WINDOWS_REPARSE_POINT_ATTRIBUTE = 0x00000400
_ENVIRONMENT_NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


# These target-wheel dependencies are resolved lazily. Older upgrade clients
# can import the newly installed migrations module into a process that still
# has pre-v8 ``defenseclaw.config`` modules cached; importing the v8 activation
# graph at module load would fail before the installed migration runner can
# enter its clean target interpreter.
def convert_v7_observability_to_v8(*args, **kwargs):
    from defenseclaw.observability.v8_migration import convert_v7_observability_to_v8 as convert

    return convert(*args, **kwargs)


def activate_v8_migration(*args, **kwargs):
    from defenseclaw.observability.v8_activation import activate_v8_migration as activate

    return activate(*args, **kwargs)


def preflight_v8_migration_activation(*args, **kwargs):
    from defenseclaw.observability.v8_activation import (
        preflight_v8_migration_activation as preflight,
    )

    return preflight(*args, **kwargs)


def inspect_v8_config(*args, **kwargs):
    from defenseclaw.config_inspect import inspect_v8_config as inspect

    return inspect(*args, **kwargs)


def read_pid_file(path: str):
    from defenseclaw.process_liveness import read_pid_file as read

    return read(path)


def pid_alive(pid: int) -> bool:
    from defenseclaw.process_liveness import pid_alive as alive

    return alive(pid)


def process_argv0_basename(pid: int) -> str | None:
    from defenseclaw.process_liveness import process_argv0_basename as basename

    return basename(pid)


def gateway_process_names() -> tuple[str, ...]:
    from defenseclaw.process_liveness import GATEWAY_PROCESS_NAMES

    return GATEWAY_PROCESS_NAMES


def _ver_tuple(v: str) -> tuple[int, ...]:
    """Parse a semver string like '0.3.0' into a comparable tuple.

    Defensive against malformed input (e.g. ``0.3.0-rc1`` from a
    development build): non-numeric segments are coerced to ``0`` so
    range comparisons never raise.
    """
    out: list[int] = []
    for part in v.split("."):
        # Strip any pre-release suffix (e.g. "0-rc1" → "0").
        m = re.match(r"\d+", part)
        out.append(int(m.group(0)) if m else 0)
    return tuple(out)


# ---------------------------------------------------------------------------
# MigrationContext
# ---------------------------------------------------------------------------


@dataclass
class MigrationContext:
    """Inputs every migration needs.

    Older single-arg migrations (``_migrate_0_3_0``) only depended on
    ``openclaw_home``; the connector-architecture-v3 wave (PR #194)
    added on-disk state under ``data_dir`` (``.env``, ``device.key``,
    ``codex_backup.json``, ``active_connector.json``, ``hooks/``), so
    the context bundles both. New migrations should prefer the
    context fields over re-deriving paths from ``os.path.expanduser``
    so tests can inject temporary directories without monkey-patching
    HOME.
    """

    openclaw_home: str
    data_dir: str
    from_version: str = ""
    to_version: str = ""
    config_path: str = ""
    # changes accumulates a one-line summary per applied step. The
    # upgrade command surfaces these so an operator can audit what the
    # no-touch migration actually changed under their HOME.
    changes: list[str] = field(default_factory=list)

    def active_config_path(self) -> str:
        if self.config_path:
            return self.config_path
        override = os.environ.get("DEFENSECLAW_CONFIG", "").strip()
        if override:
            return override
        return os.path.join(self.data_dir, "config.yaml")


class ObservabilityV8UpgradeMigrationError(RuntimeError):
    """Bounded, value-safe failure at the upgrade orchestration boundary."""

    def __init__(self, code: str) -> None:
        self.code = code
        super().__init__(f"observability v8 upgrade migration failed ({code})")


@dataclass(frozen=True)
class _PreparedObservabilityV8Migration:
    """One read-only conversion snapshot shared by preflight and activation."""

    migration: V8MigrationResult
    environment: dict[str, str] = field(repr=False)
    environment_file_present: bool
    environment_file_sha256: str = field(repr=False)


def _prepare_observability_v8_migration(
    *,
    data_dir: str,
    config_path: str,
) -> _PreparedObservabilityV8Migration | None:
    """Read and convert the active v7 source without mutating installed state."""

    environment_path = os.path.join(data_dir, ".env")
    source = _read_observability_v8_upgrade_source(config_path)
    if source is None:
        # An unconfigured installation has no schema to convert. A later setup
        # command creates a native v8 document.
        return None

    environment, environment_file_present, environment_file_sha256 = _observability_v8_upgrade_environment_snapshot(
        environment_path
    )
    migration = convert_v7_observability_to_v8(
        source,
        environment,
        source_name=config_path,
        effective_data_dir=data_dir,
    )
    return _PreparedObservabilityV8Migration(
        migration=migration,
        environment=environment,
        environment_file_present=environment_file_present,
        environment_file_sha256=environment_file_sha256,
    )


def _read_observability_v8_upgrade_source(config_path: str) -> bytes | None:
    """Read one bounded regular config leaf without following a symlink."""

    return _read_stable_observability_v8_upgrade_file(
        config_path,
        missing_ok=True,
        failure_code="source_read_failed",
        allow_oversize_sentinel=True,
    )


def _observability_v8_upgrade_file_snapshot_unchanged(
    before: os.stat_result,
    after: os.stat_result,
) -> bool:
    return (
        os.path.samestat(before, after)
        and before.st_mode == after.st_mode
        and before.st_size == after.st_size
        and before.st_mtime_ns == after.st_mtime_ns
        and before.st_ctime_ns == after.st_ctime_ns
        and getattr(before, "st_uid", None) == getattr(after, "st_uid", None)
    )


def _observability_v8_upgrade_named_snapshot_unchanged(
    opened: os.stat_result,
    named: os.stat_result,
) -> bool:
    """Compare descriptor and named views without Windows ctime conversion drift."""

    return (
        os.path.samestat(opened, named)
        and opened.st_mode == named.st_mode
        and opened.st_size == named.st_size
        and opened.st_mtime_ns == named.st_mtime_ns
        and (os.name == "nt" or opened.st_ctime_ns == named.st_ctime_ns)
        and getattr(opened, "st_uid", None) == getattr(named, "st_uid", None)
    )


def _read_stable_observability_v8_upgrade_file(
    path: str,
    *,
    missing_ok: bool,
    failure_code: str,
    allow_oversize_sentinel: bool = False,
) -> bytes | None:
    """Read one stable, bounded regular file through a no-follow descriptor."""

    try:
        named_before = os.lstat(path)
    except FileNotFoundError:
        if missing_ok:
            return None
        raise ObservabilityV8UpgradeMigrationError(failure_code) from None
    except OSError:
        raise ObservabilityV8UpgradeMigrationError(failure_code) from None
    if (
        stat.S_ISLNK(named_before.st_mode)
        or getattr(named_before, "st_file_attributes", 0) & _WINDOWS_REPARSE_POINT_ATTRIBUTE
        or not stat.S_ISREG(named_before.st_mode)
        or (not allow_oversize_sentinel and named_before.st_size > _MAX_OBSERVABILITY_V8_UPGRADE_FILE_BYTES)
    ):
        raise ObservabilityV8UpgradeMigrationError(failure_code)

    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    descriptor = -1
    try:
        descriptor = os.open(path, flags)
        opened_before = os.fstat(descriptor)
        if (
            not stat.S_ISREG(opened_before.st_mode)
            or not _observability_v8_upgrade_named_snapshot_unchanged(
                opened_before,
                named_before,
            )
            or (not allow_oversize_sentinel and opened_before.st_size > _MAX_OBSERVABILITY_V8_UPGRADE_FILE_BYTES)
        ):
            raise ObservabilityV8UpgradeMigrationError(failure_code)

        payload = bytearray()
        while len(payload) <= _MAX_OBSERVABILITY_V8_UPGRADE_FILE_BYTES:
            block = os.read(
                descriptor,
                min(
                    1024 * 1024,
                    _MAX_OBSERVABILITY_V8_UPGRADE_FILE_BYTES + 1 - len(payload),
                ),
            )
            if not block:
                break
            payload.extend(block)

        opened_after = os.fstat(descriptor)
        try:
            named_after = os.lstat(path)
        except OSError:
            raise ObservabilityV8UpgradeMigrationError(failure_code) from None
        if (
            (len(payload) > _MAX_OBSERVABILITY_V8_UPGRADE_FILE_BYTES and not allow_oversize_sentinel)
            or not _observability_v8_upgrade_file_snapshot_unchanged(
                opened_before,
                opened_after,
            )
            or not _observability_v8_upgrade_file_snapshot_unchanged(
                named_before,
                named_after,
            )
            or stat.S_ISLNK(named_after.st_mode)
            or getattr(named_after, "st_file_attributes", 0) & _WINDOWS_REPARSE_POINT_ATTRIBUTE
            or not stat.S_ISREG(named_after.st_mode)
            or not _observability_v8_upgrade_named_snapshot_unchanged(
                opened_after,
                named_after,
            )
            or (len(payload) <= _MAX_OBSERVABILITY_V8_UPGRADE_FILE_BYTES and len(payload) != opened_after.st_size)
        ):
            raise ObservabilityV8UpgradeMigrationError(failure_code)
        return bytes(payload)
    except ObservabilityV8UpgradeMigrationError:
        raise
    except OSError:
        raise ObservabilityV8UpgradeMigrationError(failure_code) from None
    finally:
        if descriptor >= 0:
            try:
                os.close(descriptor)
            except OSError:
                pass


def _migrate_observability_v8(ctx: MigrationContext) -> None:
    """Convert, target-validate, and activate config v8 (the 0.8.5 hard cut).

    ``defenseclaw migrate`` runs this after the installer has stopped the
    gateway and installed the new binaries, so validation compiles the
    candidate with the new gateway. The PID check still rejects a live
    gateway identified by the active data directory's PID file.
    """

    data_dir = os.path.abspath(os.path.expanduser(ctx.data_dir))
    config_path = os.path.abspath(os.path.expanduser(ctx.active_config_path()))
    environment_path = os.path.join(data_dir, ".env")
    _assert_observability_v8_upgrade_quiesced(data_dir)
    # 0.4.x and 0.5.0 wrote guardrail.*_enforcement_enabled, which v8 rejects.
    # The step that strips them is keyed 0.5.0 but first shipped in 0.6.0, so
    # the chain skips it for an install at 0.5.0. It is idempotent.
    _migrate_0_5_0_strip_codex_enforcement_keys(ctx)
    prepared = _prepare_observability_v8_migration(
        data_dir=data_dir,
        config_path=config_path,
    )
    if prepared is None:
        return
    environment = prepared.environment

    def validate_candidate(candidate: bytes, protected_overrides: Mapping[str, str]) -> None:
        validation_environment = dict(environment)
        validation_environment.update(protected_overrides)
        _validate_observability_v8_candidate(
            candidate,
            validation_environment,
            data_dir=data_dir,
        )

    activation = activate_v8_migration(
        prepared.migration,
        validator=validate_candidate,
        data_dir=data_dir,
        config_path=config_path,
        environment_path=environment_path,
        tighten_legacy_backup_root=True,
        environment=environment,
    )
    if activation.activated:
        ctx.changes.append("activated observability configuration schema v8")


def _preflight_observability_v8(
    ctx: MigrationContext,
    scratch_dir: str,
    *,
    gateway_binary: str | None = None,
) -> None:
    """Convert and target-validate a read-only snapshot in a scratch directory.

    The source config is only read, so a ``DEFENSECLAW_CONFIG`` outside the data
    directory is checked the same way the real migration later activates it.
    """

    data_dir = os.path.abspath(os.path.expanduser(ctx.data_dir))
    config_path = os.path.abspath(os.path.expanduser(ctx.active_config_path()))
    environment_path = os.path.join(data_dir, ".env")
    source = _read_observability_v8_upgrade_source(config_path)
    if source is None:
        return
    # The real migration strips these first (see _migrate_observability_v8).
    try:
        stripped, removed = _strip_legacy_guardrail_enforcement_keys(source.decode("utf-8"))
    except UnicodeDecodeError:
        removed = []
    if removed:
        source = stripped.encode("utf-8")
    environment = _observability_v8_upgrade_environment(environment_path)
    migration = convert_v7_observability_to_v8(
        source,
        environment,
        source_name=config_path,
        effective_data_dir=data_dir,
    )
    protected = dict(environment)
    protected.update({edit.name: edit.value for edit in migration.environment_edits})
    _validate_observability_v8_candidate(
        migration.candidate,
        protected,
        data_dir=data_dir,
        candidate_directory=scratch_dir,
        gateway_binary=gateway_binary,
    )


def _allocate_observability_v8_bundle_backup(data_dir: str) -> str:
    """Create one descriptor-pinned private bundle recovery directory."""

    if os.name != "posix":
        raise ObservabilityV8UpgradeMigrationError("local_bundle_backup_unsupported")
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    data_descriptor = -1
    root_descriptor = -1
    directory_name = ""
    try:
        data_descriptor = os.open(data_dir, flags)
        try:
            os.mkdir("backups", 0o700, dir_fd=data_descriptor)
            os.fsync(data_descriptor)
        except FileExistsError:
            pass
        root_descriptor = os.open("backups", flags, dir_fd=data_descriptor)
        root_info = os.fstat(root_descriptor)
        current_uid = getattr(os, "geteuid", os.getuid)()
        if (
            not stat.S_ISDIR(root_info.st_mode)
            or getattr(root_info, "st_uid", current_uid) not in {0, current_uid}
            or stat.S_IMODE(root_info.st_mode) != 0o700
        ):
            raise OSError("bundle backup root is not private and trusted")
        for _ in range(128):
            directory_name = f"observability-v8-bundle-{secrets.token_hex(16)}"
            try:
                os.mkdir(directory_name, 0o700, dir_fd=root_descriptor)
                os.fsync(root_descriptor)
                break
            except FileExistsError:
                continue
        else:
            raise OSError("unable to allocate bundle backup directory")
        directory = os.path.join(data_dir, "backups", directory_name)
        public = os.lstat(directory)
        if stat.S_ISLNK(public.st_mode) or stat.S_IMODE(public.st_mode) != 0o700:
            raise OSError("bundle backup directory is not private")
        return directory
    except ObservabilityV8UpgradeMigrationError:
        raise
    except OSError:
        raise ObservabilityV8UpgradeMigrationError("local_bundle_backup_failed") from None
    finally:
        if root_descriptor >= 0:
            os.close(root_descriptor)
        if data_descriptor >= 0:
            os.close(data_descriptor)


def _assert_observability_v8_upgrade_quiesced(data_dir: str) -> None:
    """Allow only absent/dead or positively identified foreign PID state."""

    pid_path = os.path.join(data_dir, "gateway.pid")
    if not os.path.lexists(pid_path):
        return
    try:
        pid_metadata = os.lstat(pid_path)
    except OSError:
        raise ObservabilityV8UpgradeMigrationError("gateway_quiescence_unknown") from None
    if stat.S_ISLNK(pid_metadata.st_mode) or not stat.S_ISREG(pid_metadata.st_mode):
        raise ObservabilityV8UpgradeMigrationError("gateway_quiescence_unknown")
    try:
        pid = read_pid_file(pid_path)
    except OSError:
        raise ObservabilityV8UpgradeMigrationError("gateway_quiescence_unknown") from None
    if pid is None:
        raise ObservabilityV8UpgradeMigrationError("gateway_quiescence_unknown")
    try:
        alive = pid_alive(pid)
    except OSError:
        raise ObservabilityV8UpgradeMigrationError("gateway_quiescence_unknown") from None
    if not alive:
        return
    try:
        basename = process_argv0_basename(pid)
    except OSError:
        raise ObservabilityV8UpgradeMigrationError("gateway_quiescence_unknown") from None
    if not basename:
        raise ObservabilityV8UpgradeMigrationError("gateway_quiescence_unknown")
    if basename in gateway_process_names():
        raise ObservabilityV8UpgradeMigrationError("gateway_not_quiesced")


def _observability_v8_upgrade_environment(environment_path: str) -> dict[str, str]:
    """Return the active dotenv plus ambient overrides without mutation."""

    snapshot, _present, _sha256 = _observability_v8_upgrade_environment_snapshot(environment_path)
    return snapshot


def _observability_v8_upgrade_environment_snapshot(
    environment_path: str,
) -> tuple[dict[str, str], bool, str]:
    """Return parsed values and a value-free identity of the exact dotenv bytes."""

    snapshot, present, digest = _read_observability_v8_upgrade_dotenv_snapshot(environment_path)
    # POSIX permits exported shell functions and other ambient entries whose
    # names cannot be referenced by the v8 ``$NAME`` grammar (for example,
    # ``BASH_FUNC_which%%``). They are unrelated to config conversion and must
    # not make an otherwise valid upgrade fail. The managed dotenv remains
    # strict: its parser rejects every malformed assignment before this merge.
    snapshot.update(
        (name, value)
        for name, value in os.environ.items()
        if _ENVIRONMENT_NAME.fullmatch(name) is not None
    )
    return snapshot, present, digest


def _read_observability_v8_upgrade_dotenv_snapshot(
    environment_path: str,
) -> tuple[dict[str, str], bool, str]:
    """Read and bind the exact active dotenv without exposing its values."""

    try:
        payload = _read_stable_observability_v8_upgrade_file(
            environment_path,
            missing_ok=True,
            failure_code="environment_read_failed",
        )
        if payload is None:
            return {}, False, hashlib.sha256(b"").hexdigest()
        lines = payload.decode("utf-8").splitlines(keepends=True)
    except ObservabilityV8UpgradeMigrationError:
        raise
    except UnicodeError:
        raise ObservabilityV8UpgradeMigrationError("environment_read_failed") from None

    snapshot: dict[str, str] = {}
    for raw in lines:
        line = raw.rstrip("\n").rstrip("\r")
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        match = _DOTENV_LINE.match(stripped)
        if match is None:
            raise ObservabilityV8UpgradeMigrationError("environment_read_failed")
        key = match.group("key")
        value = match.group("value")
        if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
            value = value[1:-1]
        snapshot[key] = value
    return snapshot, True, hashlib.sha256(payload).hexdigest()


def _validate_observability_v8_candidate(
    candidate: bytes,
    protected_environment: dict[str, str],
    *,
    data_dir: str,
    candidate_directory: str | None = None,
    gateway_binary: str | None = None,
) -> None:
    """Compile exact candidate bytes with a selected target Go binary.

    Candidate content is held in an owner-only file under the supplied staging
    directory (or the active data directory during activation). Only the path
    is placed on argv; protected values are supplied through
    ``inspect_v8_config``'s validated child environment. The file is removed
    on every success and failure path.
    """

    descriptor = -1
    candidate_path = ""
    close_failed = False
    try:
        descriptor, candidate_path = tempfile.mkstemp(
            prefix=".observability-v8-candidate-",
            suffix=".yaml",
            dir=candidate_directory or data_dir,
        )
        set_file_mode(descriptor, candidate_path, 0o600, set_owner=True)
        with os.fdopen(descriptor, "wb", closefd=True) as candidate_file:
            descriptor = -1
            candidate_file.write(candidate)
            candidate_file.flush()
            os.fsync(candidate_file.fileno())
        try:
            inspected = inspect_v8_config(
                "validate",
                config_path=candidate_path,
                data_dir=data_dir,
                environment_overrides=protected_environment,
                gateway_binary=gateway_binary,
            )
        except Exception as exc:
            from defenseclaw.config_inspect import ConfigInspectError
            from defenseclaw.observability.v8_activation import V8CandidateValidationError

            if isinstance(exc, ConfigInspectError) and exc.field_path and exc.reason:
                raise V8CandidateValidationError(exc.field_path, exc.reason) from None
            raise
        if inspected.valid is not True or inspected.config_version != 8:
            raise ObservabilityV8UpgradeMigrationError("target_validation_invalid")
    finally:
        if descriptor >= 0:
            try:
                os.close(descriptor)
            except OSError:
                close_failed = True
        if candidate_path:
            try:
                os.remove(candidate_path)
            except FileNotFoundError:
                pass
            except OSError:
                raise ObservabilityV8UpgradeMigrationError("candidate_cleanup_failed") from None
        if close_failed:
            raise ObservabilityV8UpgradeMigrationError("candidate_cleanup_failed")


# ---------------------------------------------------------------------------
# Migration: 0.3.0
# ---------------------------------------------------------------------------


def _migrate_0_3_0(ctx: MigrationContext) -> None:
    """Remove legacy defenseclaw model/provider entries from openclaw.json.

    0.2.0's guardrail setup added models.providers.defenseclaw and/or
    models.providers.litellm to openclaw.json to redirect traffic, and set
    agents.defaults.model.primary to "defenseclaw/<model>".

    The fetch interceptor introduced in 0.3.0 handles routing transparently,
    so these entries are no longer needed and must be cleaned up on upgrade.

    S3.HIGH_BUG ("Migration can overwrite live OpenClaw config with a
    stale pristine snapshot"): the previous strategy restored a pristine
    backup taken BEFORE DefenseClaw first touched openclaw.json and then
    re-applied only the plugin registration. That destroyed any model
    providers, plugin entries, approval settings, or workspace config the
    operator added between the pristine snapshot and the upgrade. The
    pristine-restore branch is removed; we always surgically patch the
    live config so operator changes are preserved.
    """
    oc_json = os.path.join(ctx.openclaw_home, "openclaw.json")
    if not os.path.isfile(oc_json):
        return

    _migrate_0_3_0_surgical(oc_json)


def _migrate_0_3_0_surgical(oc_json: str) -> None:
    """Surgically remove legacy entries from the LIVE openclaw.json.

    Mutates only the keys DefenseClaw 0.2.x added (models.providers.defenseclaw,
    models.providers.litellm, defenseclaw/litellm-prefixed primary model) and
    re-registers the 0.3.0 plugin entry. All other operator-managed config
    (other providers, plugin entries, approvals, workspace) is preserved.
    """
    try:
        with open(oc_json) as f:
            cfg = json.load(f)
    except (OSError, json.JSONDecodeError) as exc:
        click.echo(f"    openclaw.json unreadable ({exc}); skipping surgical fix")
        return

    if not isinstance(cfg, dict):
        click.echo("    openclaw.json is not a JSON object; skipping surgical fix")
        return

    changed = False
    changes = []

    # Step 1: remove ONLY the legacy defenseclaw/litellm provider entries
    # that 0.2.0 injected. Any other provider the operator added stays.
    providers = cfg.get("models", {}).get("providers", {})
    if isinstance(providers, dict):
        for key in ("defenseclaw", "litellm"):
            if key in providers:
                del providers[key]
                changes.append(f"removed providers.{key}")
                changed = True

    # Step 2: restore the unprefixed primary model name. We only touch
    # values that start with the legacy prefixes; bare model names from
    # the operator are not modified.
    model = cfg.get("agents", {}).get("defaults", {}).get("model", {})
    if isinstance(model, dict):
        primary = model.get("primary", "")
        if isinstance(primary, str) and primary.startswith(("defenseclaw/", "litellm/")):
            restored = primary.split("/", 1)[1]
            model["primary"] = restored
            changes.append(f"restored model.primary: {primary} → {restored}")
            changed = True

    # Step 3: re-register the DefenseClaw plugin entry that 0.3.0 needs.
    # We add only the keys we own; existing plugin registrations from
    # the operator are not modified.
    plugins = cfg.setdefault("plugins", {})
    if isinstance(plugins, dict):
        # plugins.allow is an exclusive allowlist: join one the operator has,
        # never create it (rel-1-0-10 GAP-0069, REVIEW-6 P3-6).
        allow = plugins.get("allow")
        if isinstance(allow, list) and allow and "defenseclaw" not in allow:
            allow.append("defenseclaw")
            changes.append("added plugins.allow[defenseclaw]")
            changed = True
        entries = plugins.setdefault("entries", {})
        if isinstance(entries, dict):
            existing = entries.get("defenseclaw")
            if not isinstance(existing, dict):
                entries["defenseclaw"] = {"enabled": True}
                changes.append("added plugins.entries.defenseclaw")
                changed = True
            elif not existing.get("enabled"):
                existing["enabled"] = True
                changes.append("enabled plugins.entries.defenseclaw")
                changed = True
        install_path = os.path.join(os.path.dirname(oc_json), "extensions", "defenseclaw")
        load = plugins.setdefault("load", {})
        if isinstance(load, dict):
            paths = load.setdefault("paths", [])
            if isinstance(paths, list) and install_path not in paths:
                paths.append(install_path)
                changes.append("added plugins.load.paths[defenseclaw]")
                changed = True

    if not changed:
        click.echo("    (no legacy entries found and plugin already registered)")
        return

    # Always back up the live config before mutating it. This gives the
    # operator a single-step rollback path if the surgical patch turns
    # out to break their setup.
    try:
        shutil.copy2(oc_json, oc_json + ".pre-0.3.0-migration")
    except OSError as exc:
        click.echo(f"    WARNING: could not back up openclaw.json ({exc})")

    # follow-up: the previous implementation used a non-atomic
    # ``open(..., "w") + json.dump`` pair which could leave the user's
    # Codex MCP config truncated mid-write if the process was killed.
    # Route through the durable same-directory replacement helper used for
    # every other migration write so a crash here is harmless: either
    # the new content is fully present or the old file is intact. We
    # use mode=0o644 (not 0o600) because openclaw.json is a regular
    # config file, not a secret store.
    payload = json.dumps(cfg, indent=2, ensure_ascii=False) + "\n"
    if not _atomic_write_text(oc_json, payload, mode=0o644):
        click.echo("    WARNING: failed to write openclaw.json atomically")
        return

    for c in changes:
        click.echo(f"    {c}")
    click.echo("    (surgical migration applied; live config preserved)")


# ---------------------------------------------------------------------------
# Migration: 0.4.0 — Connector architecture v3 (PR #194)
# ---------------------------------------------------------------------------
#
# PR #194 lands the connector v3 wave. The breaking-for-existing-users
# pieces this migration addresses, in order:
#
#   1. **DEFENSECLAW_GATEWAY_TOKEN bootstrap (S0.2)** — pre-v3 sidecars
#      fail-opened on missing token (loopback-allow). The new sidecar
#      fail-CLOSES on empty token, so any 0.3.x install that skipped
#      ``defenseclaw setup rotate-token`` would lock itself out of
#      /api/v1/inspect/* and the connector hook endpoints. We
#      synthesise a 32-byte CSPRNG hex token and atomically write it
#      to ``<data_dir>/.env`` with mode 0o600. ``OPENCLAW_GATEWAY_TOKEN``
#      is the OpenClaw gateway token and is left as it is.
#
#   2. **File perms tighten** — ``.env``, ``device.key`` and any
#      ``*_backup.json`` left behind by intermediate dev builds are
#      ``chmod 0o600`` (S0.11/S0.15/H4/M3 require credentials-bearing
#      files to be operator-only).
#
#   3. **Legacy Codex env override files (S8.1 / F31)** — older
#      releases wrote ``codex_env.sh`` / ``codex.env`` under
#      ``data_dir`` that exported a global ``OPENAI_BASE_URL``. That
#      bled into non-Codex OpenAI SDK clients on the same box. The
#      new connector patches ``~/.codex/config.toml`` instead, scoped
#      to Codex. We delete the legacy files here so an upgrade leaves
#      the operator's host pristine, regardless of whether they ever
#      sourced the file from their shell rc.
#
#   4. **OTel claw.mode enum normalisation (S3.1 / F9)** — the
#      ``defenseclaw.claw.mode`` enum used to include ``nemoclaw`` and
#      ``opencode`` (forward-looking placeholders that never shipped a
#      Connector.Name() value). After PR #194 those values fail
#      schema validation in resource.schema.json. If ``config.yaml``
#      has either pinned, we coerce them to the closest live name
#      (``openclaw`` / ``codex``) so telemetry doesn't silently drop.
#
#   5. **Active-connector state seed** — pre-v3 had no
#      ``active_connector.json``. The sidecar's connector-handoff
#      logic (teardownPreviousConnector before Setup of the new one)
#      reads this file at boot to detect a switch. For an OpenClaw-
#      only install we seed it to "openclaw" so the very first
#      sidecar boot post-upgrade does NOT think the user has just
#      switched away from a phantom prior connector.
#
# This migration is intentionally permissive on errors: an individual
# step may fail (read-only filesystem, missing parent dir, custom
# DEFENSECLAW_HOME the operator forgot to migrate to the new path) but
# the upgrade itself MUST NOT abort. Each step logs a click warning
# and the migration moves on.

# Legacy Codex env override files retired in S8.1 / F31 and finally
# the surrounding proxy surface was removed in PR #265. We still scrub
# these files on upgrade because they may exist on disk for users
# coming from a release that did write them.
_LEGACY_CODEX_ENV_FILES = ("codex_env.sh", "codex.env")

# Legacy OTel claw.mode enum values that no longer round-trip through
# resource.schema.json after PR #194. Mapping target is the closest
# live connector name; we never invent a connector that wasn't already
# enabled, so for "opencode" (forward-looking placeholder for an
# agent that never shipped) we fall back to "openclaw" too rather than
# pretend the user opted into Codex.
#
# "opencode" here is ONLY the pre-0.4.0 placeholder enum, NOT the real
# opencode connector shipped in 0.7.x. This remap is safe for the real
# connector because it runs solely inside the cursor-gated 0.4.0
# migration: a config old enough to be migrated across 0.4.0 cannot
# contain the real connector. Do not apply this map outside that gate.
_LEGACY_CLAW_MODE_REMAP = {
    "nemoclaw": "openclaw",
    "opencode": "openclaw",
}


def _migrate_0_4_0(ctx: MigrationContext) -> None:
    """No-touch migration for the connector-architecture-v3 wave (PR #194).

    Runs every step independently; any single failure is reported but
    does not block the rest of the migration. See the module-level
    docstring for the per-step rationale.
    """
    if not os.path.isdir(ctx.data_dir):
        # No data dir yet means the operator is upgrading from a
        # version that never finished its first ``defenseclaw setup``.
        # Nothing to migrate; the new sidecar will bootstrap on
        # first boot via the same firstboot.go path.
        ux.echo(f"    (no data dir at {ctx.data_dir} — fresh install will bootstrap)")
        return

    _migrate_0_4_0_token_bootstrap(ctx)
    _migrate_0_4_0_token_env_in_config(ctx)
    _migrate_0_4_0_tighten_perms(ctx)
    _migrate_0_4_0_remove_legacy_codex_env(ctx)
    _migrate_0_4_0_normalize_claw_mode(ctx)
    _migrate_0_4_0_seed_active_connector(ctx)
    _migrate_0_4_0_seed_hook_fail_mode(ctx)

    if ctx.changes:
        click.echo(f"    applied {len(ctx.changes)} change(s):")
        for c in ctx.changes:
            ux.echo(f"      • {c}")
    else:
        ux.echo("    (already on connector-v3 layout — no changes needed)")


def _migrate_0_4_0_token_bootstrap(ctx: MigrationContext) -> None:
    """Synthesise ``DEFENSECLAW_GATEWAY_TOKEN`` if missing.

    Mirrors EnsureGatewayToken in internal/gateway/firstboot.go so an
    operator running ``defenseclaw upgrade`` ends up with the same
    state the new sidecar would create on first boot. Doing it here
    means the very first post-upgrade gateway start has the token in
    place, so /api/v1/inspect/* doesn't 401 in the upgrade health
    check window.

    Comment-preservation contract: rewrites use ``_dotenv_update_keys``
    which patches matching ``KEY=VALUE`` lines in place and appends
    new keys at the end. Operator-curated comment lines, blank lines,
    and the order of unrelated keys are preserved byte-for-byte.
    """
    env_path = os.path.join(ctx.data_dir, ".env")

    existing = _parse_dotenv(env_path)

    # If the new var is already set, only fix file perms and return.
    if existing.get("DEFENSECLAW_GATEWAY_TOKEN", "").strip():
        return

    # OPENCLAW_GATEWAY_TOKEN is the OpenClaw gateway token, never the
    # DefenseClaw one (R-TOK): it stays as it is, and a separate token is
    # generated. (This step used to rename it to DEFENSECLAW_GATEWAY_TOKEN,
    # which made the OpenClaw token the master.)
    # Synthesise a 32-byte CSPRNG hex string. Use
    # secrets.token_hex which wraps os.urandom; matches the Go
    # rand.Read + hex.EncodeToString contract in firstboot.go.
    token = secrets.token_hex(32)
    if _dotenv_update_keys(
        env_path,
        updates={"DEFENSECLAW_GATEWAY_TOKEN": token},
    ):
        ctx.changes.append(f"generated first-boot DEFENSECLAW_GATEWAY_TOKEN at {env_path} (mode 0600, 32-byte CSPRNG)")


def _migrate_0_4_0_token_env_in_config(ctx: MigrationContext) -> None:
    """migrate stale ``gateway.token_env`` references.

    The 0.4.0 migration above generates ``DEFENSECLAW_GATEWAY_TOKEN`` in
    ``~/.defenseclaw/.env`` but the
    legacy installer also wrote ``gateway.token_env: OPENCLAW_GATEWAY_TOKEN``
    into ``config.yaml``. Python and TypeScript clients honour an
    explicit ``token_env`` first, so on upgraded installs they kept
    reading the (now deleted) env name and sent unauthenticated
    ``/api/v1/inspect/*`` requests. The OpenClaw plugin's tool
    inspection path turns those 401s into ``allow/observe``, so the
    enforcement bypass is silent. We rewrite ``token_env`` in
    ``config.yaml`` to the new name so the upgraded clients read the
    same key the sidecar minted.
    """
    config_path = ctx.active_config_path()
    if not os.path.isfile(config_path):
        return
    try:
        with open(config_path, encoding="utf-8") as fh:
            content = fh.read()
    except OSError:
        return
    if "OPENCLAW_GATEWAY_TOKEN" not in content:
        return
    # Conservative line-rewriter that only touches the right-hand
    # side of `token_env:` lines pointing at the legacy name. We
    # avoid a full YAML round-trip to preserve operator comments and
    # ordering byte-for-byte.
    new_lines: list[str] = []
    rewritten = 0
    for line in content.splitlines(keepends=True):
        stripped = line.lstrip()
        if stripped.startswith("token_env:") and "OPENCLAW_GATEWAY_TOKEN" in line:
            new_lines.append(line.replace("OPENCLAW_GATEWAY_TOKEN", "DEFENSECLAW_GATEWAY_TOKEN", 1))
            rewritten += 1
            continue
        new_lines.append(line)
    if rewritten == 0:
        return
    if not _atomic_write_config(config_path, "".join(new_lines), mode=0o600):
        return
    ctx.changes.append(f"migrated {rewritten} stale gateway.token_env reference(s) in config.yaml")


# Files under data_dir that carry credentials or pristine backups and
# must be operator-only. Aligned with the 0o600 mode the Go connectors
# use when they write fresh; this step exists to clean up files that a
# pre-PR194 release wrote with looser perms.
_DATA_DIR_SECRET_FILES = (
    ".env",
    "device.key",
    "codex_backup.json",
    "claudecode_backup.json",
    "zeptoclaw_backup.json",
    "codex_config_backup.json",
    "active_connector.json",
    "guardrail_runtime.json",
)


def _migrate_0_4_0_tighten_perms(ctx: MigrationContext) -> None:
    """chmod 0o600 every credentials-bearing file under data_dir.

    Idempotent: a file that is already 0o600 is unchanged (we still
    issue the chmod because it's cheap and avoids an extra stat).
    Files that don't exist are skipped silently.
    """
    for name in _DATA_DIR_SECRET_FILES:
        path = os.path.join(ctx.data_dir, name)
        if not os.path.isfile(path):
            continue
        try:
            if os.name == "nt":
                from defenseclaw.file_permissions import protect_private_file, windows_acl_write_error

                problem = windows_acl_write_error(path)
                protect_private_file(path)
                if problem is not None:
                    ctx.changes.append(f"tightened Windows DACL on {name}")
                continue
            current = os.stat(path).st_mode & 0o777
            if current == 0o600:
                continue
            os.chmod(path, 0o600)
            ctx.changes.append(f"tightened perms on {name} ({oct(current)} → 0o600)")
        except OSError as exc:
            ux.warn(f"could not chmod {path}: {exc}", indent="    ")

    managed_root = os.path.join(ctx.data_dir, "connector_backups")
    if not os.path.isdir(managed_root):
        return
    for root, _dirs, files in os.walk(managed_root):
        for filename in files:
            path = os.path.join(root, filename)
            try:
                if os.name == "nt":
                    from defenseclaw.file_permissions import protect_private_file, windows_acl_write_error

                    problem = windows_acl_write_error(path)
                    protect_private_file(path)
                    if problem is not None:
                        rel = os.path.relpath(path, ctx.data_dir)
                        ctx.changes.append(f"tightened Windows DACL on {rel}")
                    continue
                current = os.stat(path).st_mode & 0o777
                if current == 0o600:
                    continue
                os.chmod(path, 0o600)
                rel = os.path.relpath(path, ctx.data_dir)
                ctx.changes.append(f"tightened perms on {rel} ({oct(current)} → 0o600)")
            except OSError as exc:
                ux.warn(f"could not chmod {path}: {exc}", indent="    ")


def _migrate_0_4_0_remove_legacy_codex_env(ctx: MigrationContext) -> None:
    """Delete legacy codex_env.sh / codex.env files (S8.1 / F31).

    These were the global OPENAI_BASE_URL writes that bled into
    non-Codex OpenAI SDK clients. The new connector scopes routing to
    ``~/.codex/config.toml``'s ``[model_providers.*].base_url``.
    """
    for name in _LEGACY_CODEX_ENV_FILES:
        path = os.path.join(ctx.data_dir, name)
        if not os.path.isfile(path):
            continue
        try:
            delete_file_durable(path)
            ctx.changes.append(
                f"removed legacy codex env override {name} (S8.1: replaced by ~/.codex/config.toml patch)"
            )
        except OSError as exc:
            ux.warn(f"could not remove {path}: {exc}", indent="    ")


def _migrate_0_4_0_normalize_claw_mode(ctx: MigrationContext) -> None:
    """Rewrite legacy claw.mode values that fail OTel schema validation.

    We do a string-level rewrite of config.yaml rather than using the
    YAML loader because the loader pulls in the entire dataclass tree
    (which has its own back-compat handling for the very fields we are
    trying to migrate) — a surgical sed-style edit is safer here. The
    rewrite is anchored to the ``claw:`` block (via
    ``_find_top_level_block``) so a stray ``mode: nemoclaw`` somewhere
    else in config.yaml is not touched. Reading through
    ``_read_config_text`` + writing through ``_atomic_write_config``
    preserves the file's line endings, so a CRLF config is rewritten in
    place rather than flattened to LF.

    The flow-style mapping ``claw: {mode: nemoclaw}`` is intentionally
    NOT matched — those round-trip correctly through ``config.save()``
    so the operator either edited them manually or the upgrade is
    harmless.
    """
    cfg_path = ctx.active_config_path()
    if not os.path.isfile(cfg_path):
        return

    text = _read_config_text(cfg_path)
    if text is None:
        return

    block = _find_top_level_block(text, "claw")
    if not block:
        return

    body = block.group("body")
    new_body = body
    for legacy, replacement in _LEGACY_CLAW_MODE_REMAP.items():
        # Match an indented ``mode: <legacy>`` line inside the claw
        # body. The value may be bare or quoted; an inline comment
        # (``mode: nemoclaw  # legacy``) is preserved because only the
        # value group is substituted. ``(?:\r?\n|$)`` keeps a CRLF
        # terminator intact and still matches a final line with no
        # trailing newline.
        pattern = re.compile(
            r"(?P<prefix>^[ \t]+mode:[ \t]*)(?P<quote>[\"']?)"
            + re.escape(legacy)
            + r"(?P=quote)(?P<suffix>[ \t]*(?:#[^\n]*)?(?:\r?\n|$))",
            flags=re.MULTILINE,
        )
        new_body, count = pattern.subn(
            lambda m, repl=replacement: (
                f"{m.group('prefix')}{m.group('quote')}{repl}{m.group('quote')}{m.group('suffix')}"
            ),
            new_body,
        )
        if count:
            ctx.changes.append(
                f"normalized claw.mode: {legacy} → {replacement} (S3.1: legacy enum dropped from OTel schema)"
            )

    if new_body == body:
        return

    new_text = text[: block.start("body")] + new_body + text[block.end("body") :]
    if new_text == text:
        return
    if not _atomic_write_config(cfg_path, new_text):
        ux.warn(f"could not write {cfg_path}", indent="    ")


def _migrate_0_4_0_seed_active_connector(ctx: MigrationContext) -> None:
    """Seed ``<data_dir>/active_connector.json`` for pre-v3 installs.

    Without this seed, the post-upgrade sidecar boot would see no
    file and assume "first connector boot ever" — which is benign
    today, but on a future config change that surfaces a previous
    connector via guardrail.connector, the absence of an active
    connector marker would suppress the teardownPreviousConnector
    hop. Seeding the marker explicitly makes the on-disk state match
    what a fresh ``defenseclaw setup`` would have produced.
    """
    state_path = os.path.join(ctx.data_dir, "active_connector.json")
    if os.path.isfile(state_path):
        return

    # Best-effort active-connector inference. We don't load the full
    # config (it has v3-only fields) but we do read claw.mode out of
    # the raw YAML so the seed reflects the operator's actual setup.
    name = _read_active_connector_from_yaml(ctx.active_config_path())
    if not name:
        # Pre-v3 default — config.yaml's claw.mode defaulted to
        # "openclaw" and that is the only connector that pre-v3
        # supported.
        name = "openclaw"

    payload = json.dumps({"name": name}, ensure_ascii=False)
    if _atomic_write_text(state_path, payload, mode=0o600):
        ctx.changes.append(f"seeded active_connector.json with {name!r} (pre-v3 had no connector state file)")


_GUARDRAIL_BLOCK_RE = re.compile(
    # Captures the literal ``guardrail:`` header line (incl. trailing
    # newline) so we can re-emit it verbatim while inserting our key
    # immediately below it. We deliberately match only the header and
    # NOT the entire block — the block body is rewritten in place by
    # the substitution callback in _migrate_0_4_0_seed_hook_fail_mode,
    # which preserves every comment, blank line, and scalar quoting
    # choice the operator made under ``guardrail:``.
    # ``\r?\n`` so a CRLF-terminated config.yaml (Windows operator) is
    # matched too — ``[ \t]*`` does not consume ``\r``, so a bare ``\n``
    # anchor would silently skip the seed on CRLF files.
    r"^guardrail:[ \t]*\r?\n",
    flags=re.MULTILINE,
)

# Detect whether ``hook_fail_mode:`` is already present anywhere
# inside the guardrail block. The block extends from the
# ``guardrail:`` header until the next top-level YAML key (a line
# that starts at column 0 and matches ``key:``) or end-of-file.
# Scoping the search to the block itself prevents a stray
# ``hook_fail_mode:`` under another section (e.g. a hand-edited
# alternative-config dump) from suppressing the seed.
_GUARDRAIL_HOOK_FAIL_MODE_RE = re.compile(
    r"^guardrail:[ \t]*\r?\n"
    r"(?P<body>(?:[ \t]+[^\n]*\n|\n)*)",
    flags=re.MULTILINE,
)


def _migrate_0_4_0_seed_hook_fail_mode(ctx: MigrationContext) -> None:
    """Surface ``guardrail.hook_fail_mode`` in pre-existing config.yaml.

    Pre-v3 installs had no concept of a hook fail mode — every hook
    was hardcoded to fail-OPEN on any gateway error, which made the
    response-layer boundary silently leakable. The v3 wave introduced
    a dedicated config field, and v4 () flipped the
    BUILT-IN default to ``"closed"`` so new installs deny by default.

    To avoid a noisy behavior change under existing operators, this
    migration writes ``hook_fail_mode: open`` into ANY pre-existing
    config.yaml that doesn't already pin the field. That preserves
    The legacy fail-OPEN behavior for upgraders while letting fresh
    installs (which never run any migration on v4+) inherit the safer
    default. Operators see the new field on next ``cat config.yaml``
    and can opt into "closed" via ``defenseclaw guardrail fail-mode``
    or by hand-editing the YAML.

    Skipped silently when the operator has already set a value (any
    value — we never overwrite an explicit choice, even one we
    consider unsafe).

    Comment-preservation contract: the previous implementation
    round-tripped the file through ``yaml.safe_load`` +
    ``yaml.dump``, which silently stripped every comment, blank
    line, and scalar quoting choice the operator had curated. That
    was unacceptable in a no-touch migration. This implementation is
    surgical: it inserts the new key right after the ``guardrail:``
    header line, mirroring the indentation of the next non-blank
    body line so the result drops cleanly into a hand-formatted
    file. Everything else under ``guardrail:`` (comments, alphabetic
    or grouped key ordering, embedded blanks) survives byte-for-byte.
    """
    cfg_path = ctx.active_config_path()
    if not os.path.isfile(cfg_path):
        return

    text = _read_config_text(cfg_path)
    if text is None:
        return

    block_match = _GUARDRAIL_HOOK_FAIL_MODE_RE.search(text)
    if not block_match:
        # No ``guardrail:`` block at all — the operator is on the
        # no-guardrail path. Nothing to seed.
        return

    body = block_match.group("body")
    # Bail when the operator has already set the key anywhere in the
    # block — including a value we'd consider unsafe ("closed"). The
    # operator's explicit choice is sacred.
    if re.search(r"^[ \t]+hook_fail_mode\s*:", body, flags=re.MULTILINE):
        return

    indent = _detect_block_indent(body)
    # Match the file's line-ending style so we don't splice an LF line into
    # a CRLF file (which would leave mixed terminators under guardrail:).
    terminator = "\r\n" if block_match.group(0).endswith("\r\n") else "\n"
    insertion = f"{indent}hook_fail_mode: open{terminator}"
    new_text = _GUARDRAIL_BLOCK_RE.sub(
        lambda m: m.group(0) + insertion,
        text,
        count=1,
    )

    if new_text == text:
        return

    if _atomic_write_config(cfg_path, new_text):
        ctx.changes.append(
            "seeded guardrail.hook_fail_mode='open' in config.yaml "
            "(legacy fail-open behavior preserved for upgraders; v4 "
            "fresh installs default to 'closed' per )"
        )


def _detect_block_indent(body: str) -> str:
    """Return the leading whitespace of the first non-blank body line.

    Used by ``_migrate_0_4_0_seed_hook_fail_mode`` so the inserted
    ``hook_fail_mode:`` line matches the operator's indentation
    style (two-space, four-space, or tab). Falls back to two spaces
    — the form ``config.save()`` emits — when the block is empty or
    starts with non-indented content.
    """
    for raw in body.splitlines():
        if not raw.strip():
            continue
        stripped = raw.lstrip(" \t")
        return raw[: len(raw) - len(stripped)] or "  "
    return "  "


# ---------------------------------------------------------------------------
# Internal helpers (atomic writes, dotenv parsing)
# ---------------------------------------------------------------------------


# Match KEY=VALUE on a single line, tolerating optional surrounding
# whitespace and an optional ``export`` prefix that some operators
# add when they hand-edit .env. Quoted values are unwrapped — the
# round-trip writer always emits unquoted values to match
# internal/gateway/firstboot.go::appendEnvLine.
_DOTENV_LINE = re.compile(
    r"""^\s*(?:export\s+)?
        (?P<key>[A-Za-z_][A-Za-z0-9_]*)
        \s*=\s*
        (?P<value>.*?)
        \s*$
    """,
    re.VERBOSE,
)


def _parse_dotenv(path: str) -> dict[str, str]:
    """Return a KEY→VALUE dict for the dotenv at ``path``.

    Lines that don't match KEY=VALUE (comments, blank lines, multi-
    line values) are silently dropped; we only care about the keys
    this migration touches and the writer round-trips the full file
    back atomically. The legacy parser is intentionally permissive
    rather than strict to match the bash-style .env conventions
    operators are used to.
    """
    out: dict[str, str] = {}
    if not os.path.isfile(path):
        return out
    try:
        with open(path) as f:
            for raw in f:
                line = raw.rstrip("\n").rstrip("\r")
                stripped = line.strip()
                if not stripped or stripped.startswith("#"):
                    continue
                m = _DOTENV_LINE.match(stripped)
                if not m:
                    continue
                key = m.group("key")
                value = m.group("value")
                # Strip a single layer of matching quotes if present.
                if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
                    value = value[1:-1]
                out[key] = value
    except OSError:
        return {}
    return out


def _atomic_write_dotenv(path: str, kv: dict[str, str]) -> bool:
    """Write ``kv`` as a sorted KEY=VALUE dotenv with mode 0o600.

    Returns True on success, False on failure (after logging a warning
    via click.echo so the operator sees the failure in the upgrade
    output). Atomic semantics: writes to ``path + ".tmp"`` and renames
    over the target, so a crash mid-write never leaves a half-written
    .env behind. Mirrors appendEnvLine in firstboot.go.

    Use ``_dotenv_update_keys`` instead when patching an existing
    .env: this writer collapses every comment, blank line, and the
    operator's chosen key order. Reserved for the rare path where we
    are creating a brand-new .env from scratch.
    """
    try:
        with open(path, "rb") as f:
            existing = f.read()
    except OSError:
        existing = b""
    lines = [f"{k}={v}".encode() for k, v in sorted(kv.items())]
    return _atomic_write_text(path, serialize_dotenv(lines, existing).decode("utf-8"), mode=0o600)


def _dotenv_update_keys(
    path: str,
    *,
    updates: dict[str, str] | None = None,
    removes: tuple[str, ...] = (),
) -> bool:
    with locked_file_update(path):
        return _dotenv_update_keys_locked(path, updates=updates, removes=removes)


def _dotenv_update_keys_locked(
    path: str,
    *,
    updates: dict[str, str] | None = None,
    removes: tuple[str, ...] = (),
) -> bool:
    """Patch a .env file in place, preserving comments and unrelated keys.

    The previous round-trip writer (``_atomic_write_dotenv`` over a
    parsed dict) lost every comment line, blank line, and the
    operator's chosen key order — unacceptable in a no-touch
    migration that we promise leaves the operator's curation intact.

    Algorithm:

      1. Read the file into memory as a list of raw lines (with line
         endings preserved).
      2. Walk every line. If it matches ``KEY=VALUE`` (the same
         permissive grammar ``_parse_dotenv`` accepts) AND its key is
         in ``removes``, drop the line. AND its key is in ``updates``,
         rewrite it as ``KEY=NEW_VALUE`` (preserving the trailing
         newline style of the original line) and mark the key as
         consumed. Otherwise keep the line verbatim.
      3. For any key in ``updates`` that wasn't seen during the walk,
         append ``KEY=VALUE`` at the end.
      4. Atomically write the result with mode ``0o600``.

    The function is idempotent and safe to re-run on an already-
    patched file (no-op when the desired KEY=VALUE pairs already
    match the file). Returns ``True`` on a successful write or no-op,
    ``False`` on a write failure (after logging via ``click.echo``).

    Used by ``_migrate_0_4_0_token_bootstrap`` to set
    ``DEFENSECLAW_GATEWAY_TOKEN`` without trampling operator-curated
    comments. The same helper is suitable for any future migration
    that needs to flip a single key in an existing .env.
    """
    upd = dict(updates or {})
    rem = set(removes)
    if not upd and not rem:
        return True

    if not os.path.isfile(path):
        # No existing file → fall back to the bulk writer because there
        # is nothing operator-curated to preserve. Comments don't exist
        # in a file we just synthesised.
        return _atomic_write_dotenv(path, upd)

    try:
        with open(path, "rb") as f:
            existing = f.read()
    except OSError as exc:
        ux.warn(f"could not read {path}: {exc}", indent="    ")
        return False

    out_lines: list[str] = []
    consumed: set[str] = set()
    changed = False

    for raw_bytes in existing.splitlines():
        raw = raw_bytes.decode("utf-8")
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            out_lines.append(raw)
            continue

        m = _DOTENV_LINE.match(stripped)
        if not m:
            out_lines.append(raw)
            continue

        key = m.group("key")
        if key in rem:
            changed = True
            continue  # drop the line entirely
        if key in upd:
            new_line = f"{key}={upd[key]}"
            if new_line != raw:
                changed = True
            out_lines.append(new_line)
            consumed.add(key)
            continue
        out_lines.append(raw)

    # Append keys that weren't already in the file; the serializer ends every
    # line, so the appended block never glues itself onto the previous line.
    pending = [k for k in upd if k not in consumed]
    for key in pending:
        out_lines.append(f"{key}={upd[key]}")
        changed = True

    if not changed:
        # Still chmod to 0o600 in case the file's mode drifted; this
        # mirrors the perm-tighten step's guarantee.
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
        return True

    body = serialize_dotenv([line.encode("utf-8") for line in out_lines], existing)
    return _atomic_write_text(path, body.decode("utf-8"), mode=0o600)


def _atomic_write_config(path: str, body: str, *, mode: int = 0o644) -> bool:
    """Write the config document ``path`` under the config writer's lock and
    record a ``config.generation.json`` generation (actor ``migration``).

    ``path`` is ``MigrationContext.active_config_path()``: ``config.yaml``, or
    the file ``DEFENSECLAW_CONFIG`` names, whatever its name. Taking the lock
    only for a file named ``config.yaml`` let the 0.x import rewrite such a
    config next to a running writer, with no generation (GAP-1455). The 0.x
    import steps write config shapes the v8 validator does not accept, so
    they skip the writer's validation."""
    from defenseclaw.config_writer import ACTOR_MIGRATION, hold_lock, record_generation

    with hold_lock(path, timeout_s=None):
        if not _atomic_write_text(path, body, mode=mode):
            return False
        record_generation(path, hashlib.sha256(body.encode("utf-8")).hexdigest(), ACTOR_MIGRATION, "0.x import")
    return True


def _atomic_write_text(path: str, body: str, *, mode: int = 0o644) -> bool:
    """Atomically write ``body`` to ``path``. The config document goes
    through :func:`_atomic_write_config`, which also takes the writer's lock.

    The temp-file creation is hardened: it uses :func:`tempfile.mkstemp`
    in the *target* directory so the bytes never exist on disk under a
    predictable name, applies the file mode from creation, refuses to
    write through a pre-existing symlink at ``path``, and calls
    :func:`os.fsync` before the write-through native replacement so a crash
    cannot leave a half-written file or an uncommitted Windows rename. For
    secret-bearing writes
    (``mode <= 0o600``) the parent directory is tightened to 0o700 first,
    even when it already exists with a more permissive mode. Non-secret
    writes (``mode > 0o600``, e.g. the surgical ``openclaw.json``
    migration at 0o644) leave the parent permissions alone, since
    restricting the parent of a world-readable file would break unrelated
    readers without improving confidentiality.

    File mode: secret-bearing writes (``mode <= 0o600``) always pin the
    requested tight mode and are never widened. Non-secret rewrites
    preserve an existing file's current permissions across the rewrite,
    so a ``config.yaml`` an operator locked down to 0o600 is not silently
    widened to the 0o644 default; ``mode`` is only the fallback for a
    newly-created file.

    Returns True on success.
    """
    import tempfile

    parent = os.path.dirname(path) or "."
    try:
        os.makedirs(parent, mode=0o700, exist_ok=True)
    except OSError as exc:
        ux.warn(f"could not create {parent}: {exc}", indent="    ")
        return False
    # Tighten the parent dir even when it already existed with a more
    # permissive mode (`exist_ok=True` does not re-apply the mode arg).
    if mode <= 0o600:
        try:
            os.chmod(parent, 0o700)
        except OSError:
            pass
    if os.path.islink(path):
        ux.warn(
            f"refusing to follow symlink at secret target {path}",
            indent="    ",
        )
        return False
    # Secret-bearing writes (mode <= 0o600) pin the requested tight mode
    # and are never widened. Non-secret rewrites preserve the existing
    # file's permissions so an operator-tightened config is not widened to
    # the default; ``mode`` is the fallback for a newly-created file.
    if mode <= 0o600:
        effective_mode = mode
    else:
        try:
            effective_mode = os.stat(path).st_mode & 0o777
        except OSError:
            effective_mode = mode
    fd = -1
    tmp_path: str | None = None
    try:
        fd, tmp_path = tempfile.mkstemp(
            prefix=".tmp.",
            suffix=os.path.basename(path) or ".tmp",
            dir=parent,
        )
        if os.name == "nt" and mode > 0o600 and os.path.exists(path):
            copy_windows_dacl(path, tmp_path)
        else:
            set_file_mode(fd, tmp_path, effective_mode, set_owner=True)
        # newline="" writes ``body`` byte-for-byte (no \n -> os.linesep
        # translation), so a caller that preserved a file's CRLF endings
        # does not get them doubled to \r\r\n on Windows.
        with os.fdopen(fd, "w", encoding="utf-8", newline="") as f:
            fd = -1  # ownership transferred; fdopen closes on exit
            f.write(body)
            f.flush()
            os.fsync(f.fileno())
        replace_file_durable(tmp_path, path)
        # Re-apply the effective mode after replace in case the FS quirks
        # restored a different mode (e.g. tmpfs ACL inheritance).
        try:
            os.chmod(path, effective_mode)
        except OSError:
            pass
        return True
    except OSError as exc:
        ux.warn(f"could not write {path}: {exc}", indent="    ")
        return False
    finally:
        if fd != -1:
            try:
                os.close(fd)
            except OSError:
                pass
        if tmp_path and os.path.exists(tmp_path):
            try:
                os.remove(tmp_path)
            except OSError:
                pass


def _read_config_text(cfg_path: str) -> str | None:
    """Read a ``config.yaml`` for in-place rewriting, preserving newlines.

    ``newline=""`` disables Python's universal-newline translation so a
    CRLF file (a Windows operator's config, or one copied from a Windows
    host) keeps its ``\\r\\n`` bytes verbatim. Paired with
    ``_atomic_write_config`` (which also writes byte-for-byte), a migration
    that edits a single line does not silently reflow the whole file from
    CRLF to LF. Returns ``None`` (after warning) when the file cannot be
    read so callers can bail without special-casing the error themselves.

    Every surgical ``config.yaml`` rewriter reads through here so the
    newline contract lives in one place instead of being re-derived
    (and occasionally forgotten) per migration.
    """
    try:
        # utf-8-sig drops a byte order mark (GAP-0386), so a rewrite of the
        # first key matches and the file is written back without it.
        with open(cfg_path, encoding="utf-8-sig", newline="") as f:
            text = f.read()
        from defenseclaw.sandbox_keys import sandbox_version_shape_error

        try:
            refused = sandbox_version_shape_error(yaml.safe_load(text))
        except yaml.YAMLError:
            refused = None  # The migration's existing parser reports malformed YAML.
        if refused is not None:
            raise MigrationError(refused[1])
        return text
    except OSError as exc:
        ux.warn(f"could not read {cfg_path}: {exc}", indent="    ")
        return None


# Body of a top-level YAML block: every indented or blank line beneath
# the header, stopping at the next column-0 key or end-of-file.
#
#   * ``[ \t]+[^\n]*\n``  — an indented line. ``[^\n]*`` swallows a
#     trailing ``\r`` so CRLF lines match without a dedicated branch.
#   * ``\r?\n``           — a blank line, CRLF-aware so a blank ``\r\n``
#     inside the block is not mistaken for the block's end (a bare
#     ``\n`` branch would stop at the ``\r`` and truncate the body).
#   * trailing ``(?:[ \t]+[^\n]*)?`` — an optional final indented line
#     with NO trailing newline, so a config whose last line lacks an EOL
#     terminator is still captured (and therefore still rewritable).
_TOP_LEVEL_BLOCK_BODY = r"(?P<body>(?:[ \t]+[^\n]*\n|\r?\n)*(?:[ \t]+[^\n]*)?)"


def _find_top_level_block(text: str, key: str) -> re.Match[str] | None:
    """Locate a column-0 ``<key>:`` block and capture its indented body.

    Returns the match (with a named ``body`` group spanning the block
    body) or ``None`` when no such block exists. Header and body are both
    CRLF-aware and tolerate a final line without a trailing newline.

    The surgical config rewriters (``claw.mode`` normalize, legacy
    enforcement-key strip, gateway ``token_env`` realign) all locate
    their block through here so "what counts as a top-level YAML block"
    has exactly one definition. Previously each hand-rolled its own
    regex, which is how the CRLF handling drifted apart between them.
    """
    return re.search(
        r"^" + re.escape(key) + r":[ \t]*\r?\n" + _TOP_LEVEL_BLOCK_BODY,
        text,
        flags=re.MULTILINE,
    )


_TOP_LEVEL_KEY_LINE_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_-]*\s*:")


def _find_top_level_yaml_block_body_span(text: str, key: str) -> tuple[int, int] | None:
    """Return the body span for a top-level YAML block.

    Unlike ``_find_top_level_block``, this helper treats top-level sequence
    entries (``- name: ...``) as block body lines. PyYAML emits that style for
    top-level lists by default, so migrations that inspect ``audit_sinks:``
    need this broader matcher.
    """
    header_match = re.search(
        r"^" + re.escape(key) + r":[ \t]*(?:#[^\n]*)?\r?\n",
        text,
        flags=re.MULTILINE,
    )
    if not header_match:
        return None

    pos = header_match.end()
    end = pos
    while end < len(text):
        line_end = text.find("\n", end)
        if line_end == -1:
            line = text[end:]
            next_pos = len(text)
        else:
            line = text[end : line_end + 1]
            next_pos = line_end + 1

        if _TOP_LEVEL_KEY_LINE_RE.match(line):
            break
        end = next_pos

    return pos, end


def _read_active_connector_from_yaml(cfg_path: str) -> str:
    """Best-effort extract of ``claw.mode`` / ``guardrail.connector``.

    We do not import yaml here because PyYAML's loader will eagerly
    evaluate every key against the v3 schema (which produces noisy
    warnings on a pre-v3 file). The migration only needs the active
    connector NAME, so a regex scoped to the ``claw:`` and
    ``guardrail:`` blocks is sufficient and avoids depending on the
    Config dataclass shape.
    """
    if not os.path.isfile(cfg_path):
        return ""
    from defenseclaw.config import read_config_text

    try:
        text = read_config_text(cfg_path)
    except OSError:
        return ""

    # Scope the value search to the block body captured by
    # ``_find_top_level_block`` instead of one monolithic regex over
    # the whole file. The previous pattern wrapped the block body in a
    # lazy ``(?:[ \t]+[^\n]*\n)*?`` and required a trailing
    # ``connector:``/``mode:`` line; when that key was ABSENT from a
    # large block (e.g. a 30-line ``guardrail:`` with no
    # ``connector:``), the ambiguous ``[ \t]+`` / ``[^\n]*`` overlap
    # forced catastrophic backtracking (seconds of 100% CPU on a real
    # config) — a ReDoS that hung ``defenseclaw upgrade`` at the v3
    # active-connector seed. ``_find_top_level_block`` captures the
    # body in linear time, and the per-line ``^[ \t]+<field>:`` search
    # below is anchored with no nested unbounded quantifier, so it
    # cannot backtrack pathologically.
    def _value_in_block(key: str, field: str) -> str:
        block = _find_top_level_block(text, key)
        if not block:
            return ""
        # ``(?:#[^\n]*)?`` accepts a trailing YAML inline comment so a
        # hand-edited ``connector: codex  # gpt only`` still resolves;
        # ``(?:\r?\n|$)`` keeps the match CRLF- and EOF-safe.
        field_match = re.search(
            r"^[ \t]+" + re.escape(field) + r":[ \t]*[\"']?"
            r"([A-Za-z0-9_-]+)[\"']?[ \t]*(?:#[^\n]*)?(?:\r?\n|$)",
            block.group("body"),
            flags=re.MULTILINE,
        )
        if field_match and field_match.group(1).strip():
            return field_match.group(1)
        return ""

    # guardrail.connector wins if explicitly set (matches Config
    # .activeConnector precedence in claw.go); else fall back to
    # claw.mode.
    connector = _value_in_block("guardrail", "connector")
    if connector:
        return _normalize_legacy_connector(connector)

    mode = _value_in_block("claw", "mode")
    if mode:
        return _normalize_legacy_connector(mode)
    return ""


def _normalize_legacy_connector(name: str) -> str:
    """Map legacy enum names to their post-PR194 canonical equivalents."""
    n = name.strip().lower()
    return _LEGACY_CLAW_MODE_REMAP.get(n, n)


# ---------------------------------------------------------------------------
# Migration: 0.5.0 — Purge stale flat-layout policy bundle
# ---------------------------------------------------------------------------
#
# Background: ≤0.3.x installers wrote the OPA policy bundle directly under
# ``<data_dir>/policies/`` (flat layout). 0.4.x switched to the canonical
# nested layout under ``<data_dir>/policies/rego/``. The upgrade path
# never deleted the flat-layout files, so operators ended up with BOTH
# copies on disk:
#
#   <data_dir>/policies/guardrail.rego          ← stale flat copy (March '26)
#   <data_dir>/policies/data.json               ← stale flat copy
#   <data_dir>/policies/rego/guardrail.rego     ← canonical (with HILT logic)
#   <data_dir>/policies/rego/data.json          ← canonical (with HILT data)
#
# The Go loader's ``resolveRegoDir`` (internal/policy/engine.go) used to
# prefer the parent layout first, so it compiled the OLD modules. The
# stale ``guardrail.rego`` predates the HILT confirm branch, so HIGH
# severity prompt-stage findings always returned ``alert`` — never
# ``confirm``. The HILT dialog still appeared at tool-call time because
# that path runs through a separate, non-Rego decision tree and reads
# HILT directly from ``config.yaml``. Net effect: HILT looked half-broken
# (only on tool calls, not on prompts) until the operator manually
# noticed the duplicate files.
#
# The Go loader was fixed to prefer the nested layout in the same
# changelist as this migration. The migration here closes the loop on
# disk so the residue doesn't keep tempting operators (or future
# debugging sessions) to question whether the right module is loaded.

# Files we know shipped under the legacy flat layout (≤0.3.x). The
# canonical 0.4.x bundle puts every one of these under ``policies/rego/``,
# so a flat-layout copy is, by definition, residue. We leave any other
# flat .rego files alone — operators sometimes drop hand-rolled custom
# rules into ``policies/`` and the migration must never destroy operator
# data.
_LEGACY_FLAT_REGO_FILENAMES = (
    "admission.rego",
    "audit.rego",
    "firewall.rego",
    "guardrail.rego",
    "sandbox.rego",
    "skill_actions.rego",
    "admission_test.rego",
    "audit_test.rego",
    "firewall_test.rego",
    "guardrail_test.rego",
    "sandbox_test.rego",
    "skill_actions_test.rego",
)


def _migrate_0_5_0(ctx: MigrationContext) -> None:
    """0.5.0 upgrade — two independent sub-steps.

    Step 1: ``_migrate_0_5_0_purge_flat_policy_bundle``
            Deletes the legacy flat-layout policy bundle now that the
            Go loader prefers ``<data_dir>/policies/rego/``. Closes
            the HILT prompt-stage confirm-verdict regression.

    Step 2: ``_migrate_0_5_0_strip_codex_enforcement_keys``
            Removes the retired ``codex_enforcement_enabled`` and
            ``claudecode_enforcement_enabled`` guardrail keys from
            config.yaml. The LLM proxy data path for Codex / Claude
            Code is removed in 0.5.0; enforcement is now selected by
            the existing ``guardrail.mode`` field via the agent's
            native hook bus (PreToolUse deny verdict on policy hits).

    Each sub-step is independent and isolated by its own try/except
    so a failure in one does not block the other. The migration as a
    whole is permissive on errors — the upgrade itself NEVER aborts;
    failures are logged and surfaced via ``defenseclaw doctor --fix``.
    """
    try:
        _migrate_0_5_0_purge_flat_policy_bundle(ctx)
    except Exception as exc:  # noqa: BLE001 — never abort upgrade on migration error
        ux.warn(f"policy-bundle cleanup step failed: {exc}", indent="    ")
    try:
        _migrate_0_5_0_strip_codex_enforcement_keys(ctx)
    except Exception as exc:  # noqa: BLE001 — never abort upgrade on migration error
        ux.warn(f"legacy enforcement-key strip step failed: {exc}", indent="    ")


def _migrate_0_5_0_purge_flat_policy_bundle(ctx: MigrationContext) -> None:
    """Delete the legacy flat-layout policy bundle if a nested one exists.

    Why this is safe:

    1. Only runs when the canonical nested layout is present at
       ``<data_dir>/policies/rego/``. If the nested directory is missing
       (operator deleted it, or stayed on the flat layout deliberately),
       we do nothing — preserving the operator's chosen layout.

    2. Only deletes files we shipped ourselves. Any *.rego file at the
       flat path that is NOT in ``_LEGACY_FLAT_REGO_FILENAMES`` is left
       alone so a hand-curated custom rule never disappears mid-upgrade.

    3. Durable on a per-file basis: each live name is atomically renamed to an
       inert tombstone before deletion. A crash cannot resurrect a legacy
       filename that a downgraded process would consume again. A failure to
       remove one file does not abort the migration.

    4. Idempotent: re-running on a clean install (no flat residue) is a
       no-op.

    The migration also retires ``<data_dir>/policies/data.json`` when a
    canonical ``<data_dir>/policies/rego/data.json`` exists. The flat
    data.json no longer feeds the loader after the engine fix, but it
    is the single most common source of confusion ("which data.json
    does the gateway read?") and the upgrade is the right time to
    eliminate the duplicate.
    """
    policies_dir = os.path.join(ctx.data_dir, "policies")
    nested_dir = os.path.join(policies_dir, "rego")

    if not os.path.isdir(nested_dir):
        # Operator removed or never installed the canonical layout.
        # Nothing to migrate; deleting the flat bundle here would leave
        # the gateway with no policy at all.
        return

    # Require at least one canonical .rego file before we touch the
    # flat layout. ``hasRegoFiles`` in the Go loader is satisfied by a
    # single .rego file, so we mirror that contract here.
    canonical_rego_present = any(
        name.endswith(".rego") for name in os.listdir(nested_dir) if os.path.isfile(os.path.join(nested_dir, name))
    )
    if not canonical_rego_present:
        return

    removed_rego: list[str] = []
    for name in _LEGACY_FLAT_REGO_FILENAMES:
        flat_path = os.path.join(policies_dir, name)
        if not os.path.isfile(flat_path):
            continue
        try:
            delete_file_durable(flat_path)
            removed_rego.append(name)
        except OSError as exc:
            ux.warn(f"could not remove {flat_path}: {exc}", indent="    ")

    if removed_rego:
        ctx.changes.append(
            "removed legacy flat-layout policy bundle "
            f"({len(removed_rego)} file(s)) from {policies_dir} — "
            "fixes HILT prompt-stage confirm verdicts that were "
            "silently returning 'alert' against the stale modules"
        )

    # Retire the duplicate data.json if a canonical one exists. We only
    # touch the flat copy when we are CERTAIN the nested copy is the
    # one being read (canonical rego files present, nested data.json
    # exists), so an upgrade can never leave the gateway with no data.
    #
    # Non-destructive contract:
    #
    # * If the flat copy is byte-identical to the nested copy, delete it
    #   (pure residue, nothing to lose).
    # * If the contents differ, rename to ``data.json.pre-0.5.0`` so any
    #   operator hand-edits land in an obvious sidecar file rather than
    #   disappearing silently. The post-fix loader doesn't read either
    #   path at the flat layout, so the gateway sees no behavior change
    #   either way.
    # * Symlinks at the flat path are left alone — operators sometimes
    #   point ``policies/data.json`` at the nested copy on purpose, and
    #   removing or renaming a symlink could break that pattern.
    #
    # This trades a one-time stat+compare cost (tens of microseconds on
    # any realistic data.json) for "operator never loses an edit they
    # didn't realize was being orphaned by the engine fix".
    nested_data = os.path.join(nested_dir, "data.json")
    flat_data = os.path.join(policies_dir, "data.json")
    if not (os.path.isfile(nested_data) and os.path.isfile(flat_data)):
        return

    # Skip symlinks: filecmp on a symlink would resolve through it and
    # potentially short-circuit to "identical", but then durable deletion
    # would unlink the symlink while the operator's intent was a live
    # alias. Leave symlinks for operators to retire manually.
    if os.path.islink(flat_data):
        return

    import filecmp

    try:
        identical = filecmp.cmp(flat_data, nested_data, shallow=False)
    except OSError as exc:
        ux.warn(
            f"could not compare {flat_data} and {nested_data}: {exc}",
            indent="    ",
        )
        return

    if identical:
        try:
            delete_file_durable(flat_data)
            ctx.changes.append(f"removed duplicate {flat_data} (canonical {nested_data} is the one the loader reads)")
        except OSError as exc:
            ux.warn(f"could not remove {flat_data}: {exc}", indent="    ")
        return

    # Differs from the nested canonical copy. Rename instead of delete
    # so any operator customization is preserved. Pick a fresh suffix
    # if one already exists from a prior partial upgrade so we never
    # clobber an earlier preservation.
    base_backup = flat_data + ".pre-0.5.0"
    backup_path = base_backup
    suffix = 1
    while os.path.exists(backup_path):
        backup_path = f"{base_backup}.{suffix}"
        suffix += 1
        if suffix > 100:  # noqa: PLR2004 — sanity cap on degenerate dirs
            ux.warn(
                f"too many existing backups at {base_backup}.* — leaving flat data.json in place",
                indent="    ",
            )
            return
    try:
        replace_file_durable(flat_data, backup_path)
        ctx.changes.append(
            f"preserved operator-edited {flat_data} as {backup_path} "
            f"(differed from canonical {nested_data}; the gateway no longer "
            "reads the flat path after the resolveRegoDir fix)"
        )
    except OSError as exc:
        ux.warn(
            f"could not rename {flat_data} → {backup_path}: {exc}",
            indent="    ",
        )


# ---------------------------------------------------------------------------
# Migration: 0.5.0 — sub-step: strip legacy guardrail.*_enforcement_enabled
# ---------------------------------------------------------------------------
#
# 0.5.0 also retires the LLM proxy data path for Codex and Claude
# Code. Pre-0.5.0 guardrail config exposed two boolean fields that
# selected between the (now-removed) LLM proxy data path and the
# hook-only data path for those connectors:
#
#   guardrail.codex_enforcement_enabled: bool
#   guardrail.claudecode_enforcement_enabled: bool
#
# Both fields are gone from the schema. The only supported enforcement
# surface for those connectors is now the agent's native hook bus
# (PreToolUse / UserPromptSubmit / PostToolUse). Enforcement vs
# observation is selected via the existing ``guardrail.mode`` field —
# ``action`` causes the PreToolUse hook to return a deny verdict on
# policy hits, ``observe`` records only.
#
# Pre-0.5.0 config.yaml files on disk carry the legacy fields. The Go
# loader (which uses viper's UnmarshalExact) and the Python config
# loader (Pydantic with strict=False) both quietly ignore unknown
# keys today, so leaving them in place would not break boot. But:
#
#   * The TUI's "configedit" panel would surface stale fields the
#     operator can no longer edit usefully.
#   * ``defenseclaw doctor`` may complain about config drift.
#   * Operators reading config.yaml would have no way of knowing
#     whether the fields still matter; the file is the source of
#     truth for "what is this gateway doing" and dead fields make
#     that diagnostic noisy.
#
# The cleanup is byte-level (no YAML round-trip) so operator
# comments, blank lines, and key ordering inside the ``guardrail:``
# block are preserved exactly. The substitution is anchored to the
# guardrail block — a stray top-level ``codex_enforcement_enabled``
# elsewhere in config.yaml is intentionally NOT touched.

# Legacy keys to strip from the ``guardrail:`` block. The two
# enforcement booleans are mutually independent — an operator who
# explicitly opted into one but not the other will have only one key
# on disk; the migration handles either combination.
_LEGACY_GUARDRAIL_ENFORCEMENT_KEYS: tuple[str, ...] = (
    "codex_enforcement_enabled",
    "claudecode_enforcement_enabled",
)


def _strip_legacy_guardrail_enforcement_keys(text: str) -> tuple[str, list[str]]:
    """Return ``text`` without the guardrail.*_enforcement_enabled lines, and which were removed."""

    block_match = _find_top_level_block(text, "guardrail")
    if not block_match:
        return text, []

    body_start = block_match.start("body")
    body_end = block_match.end("body")
    new_body = block_match.group("body")

    removed: list[str] = []
    for key in _LEGACY_GUARDRAIL_ENFORCEMENT_KEYS:
        # Delete the whole line carrying the legacy key (with its
        # terminator). The pattern accepts any value form (quoted /
        # unquoted bool, optional inline comment) and any leading
        # indentation the operator chose. ``(?:\r?\n|$)`` removes the
        # CRLF terminator with the line (no orphaned ``\r`` left behind)
        # and also matches a final key line with no trailing newline.
        pattern = re.compile(
            r"^[ \t]+" + re.escape(key) + r"\s*:[^\n]*(?:\r?\n|$)",
            flags=re.MULTILINE,
        )
        new_body, count = pattern.subn("", new_body)
        if count:
            removed.append(key)
    return text[:body_start] + new_body + text[body_end:], removed


def _migrate_0_5_0_strip_codex_enforcement_keys(ctx: MigrationContext) -> None:
    """Drop legacy guardrail.*_enforcement_enabled keys from config.yaml.

    Idempotent: a config.yaml that has already been migrated (no
    matching keys present) is a no-op. Failures on read or write are
    logged via ux.warn and the migration continues — leaving stale
    keys in place is strictly less bad than aborting the upgrade.

    Comment-preservation contract: each match is deleted line-by-line
    inside the ``guardrail:`` block, including any trailing inline
    comment on the same line (``codex_enforcement_enabled: true  #
    legacy``). Surrounding lines — comments above/below, blank
    separator lines, and unrelated keys — are untouched. The
    indentation of the deleted line is also preserved structurally
    by virtue of the regex never touching neighbouring lines.

    Action-mode preservation: this migration only DELETES keys. It
    does NOT mutate ``guardrail.mode``. An operator who had set
    ``codex_enforcement_enabled: true`` AND ``guardrail.mode: action``
    keeps action mode (it now routes through the hook surface
    automatically). An operator who had set ``true`` but left mode at
    ``observe`` is left at observe — the same posture they had before
    the upgrade, just expressed through the surviving knob.
    """
    cfg_path = ctx.active_config_path()
    if not os.path.isfile(cfg_path):
        return

    text = _read_config_text(cfg_path)
    if text is None:
        return

    new_text, removed = _strip_legacy_guardrail_enforcement_keys(text)
    if not removed:
        return

    if not _atomic_write_config(cfg_path, new_text):
        ux.warn(f"could not write {cfg_path}", indent="    ")
        return

    ctx.changes.append(
        "stripped legacy guardrail enforcement key(s) "
        f"({', '.join(removed)}) from config.yaml — Codex/Claude Code "
        "now enforce via the agent's native hook bus selected by "
        "guardrail.mode (action returns a PreToolUse deny verdict)"
    )


# ---------------------------------------------------------------------------
# Migration: gateway.token_env realignment (registered at version 0.7.0)
# ---------------------------------------------------------------------------
#
# The version key in MIGRATIONS is what the cursor uses to decide
# whether to fire — symbol names and docstrings deliberately avoid
# pinning to it so a future release manager can re-key without
# touching the implementation.


def _migrate_gateway_token_env_realign(ctx: MigrationContext) -> None:
    """Single-step wrapper around ``_align_gateway_token_env_in_config``.

    Repoints stale ``gateway.token_env: OPENCLAW_GATEWAY_TOKEN`` in
    config.yaml to the canonical ``DEFENSECLAW_GATEWAY_TOKEN`` so
    the Python CLI and the Go gateway agree on the env var name
    out of the box. The runtime fall-through in
    ``GatewayConfig.resolved_token`` already MASKS the drift; this
    migration cleans up the config so operators no longer rely on
    that fall-through.

    Wrapped in try/except per the migration playbook — a failure in
    this step never aborts the upgrade; the auto-detect fall-through
    keeps the CLI working until the operator runs ``defenseclaw
    doctor --fix`` (which does the same rewrite under operator
    confirmation).
    """
    try:
        _align_gateway_token_env_in_config(ctx)
    except Exception as exc:  # noqa: BLE001 — never abort upgrade on migration error
        ux.warn(f"gateway token_env rename step failed: {exc}", indent="    ")


def _align_gateway_token_env_in_config(ctx: MigrationContext) -> None:
    """Rewrite ``gateway.token_env: OPENCLAW_GATEWAY_TOKEN`` → ``DEFENSECLAW_GATEWAY_TOKEN``.

    Trigger conditions (ALL must hold):

    * ``config.yaml`` exists at ``<data_dir>/config.yaml``.
    * The file contains a ``gateway:`` block with
      ``token_env: OPENCLAW_GATEWAY_TOKEN`` (the bootstrap default
      from before the rebranding fix's defaults patch).
    * The dotenv at ``<data_dir>/.env`` carries
      ``DEFENSECLAW_GATEWAY_TOKEN`` with a non-empty value (the
      0.4.0 token-bootstrap migration normally promotes the legacy
      var into this name; this migration just finishes the job on
      the config side).

    The dotenv-population check is the safety gate: we never want to
    repoint ``token_env`` at an env var that doesn't exist anywhere,
    because that turns a *silently-working-via-fall-through* config
    into a *visibly-broken-with-no-fall-back* one. Better to leave
    the legacy default in place and let the auto-detect ladder keep
    serving requests.

    Idempotent: if ``token_env`` already says
    ``DEFENSECLAW_GATEWAY_TOKEN`` (Phase 3 default, or already
    migrated), this is a no-op.

    Comment-preservation contract: the regex matches ONLY the
    ``token_env:`` line inside the ``gateway:`` block. Inline
    comments on the same line are preserved; surrounding comments,
    blank separators, and unrelated keys are untouched. Indentation
    of the rewritten line is preserved exactly (we substitute the
    value, not the line).

    Custom-override safety: if ``token_env`` points at any var name
    OTHER than ``OPENCLAW_GATEWAY_TOKEN`` (operator pinned a custom
    name via ``defenseclaw setup gateway``), the migration leaves it
    alone. Operator intent always wins over migration defaults.
    """
    cfg_path = ctx.active_config_path()
    if not os.path.isfile(cfg_path):
        return

    # Safety gate: only proceed if the canonical token is actually
    # set in the dotenv. Without this, we'd repoint at an empty var
    # and break the request path that the Phase 1+2 fall-through is
    # currently keeping alive.
    env_path = os.path.join(ctx.data_dir, ".env")
    existing_env = _parse_dotenv(env_path)
    if not existing_env.get("DEFENSECLAW_GATEWAY_TOKEN", "").strip():
        return

    text = _read_config_text(cfg_path)
    if text is None:
        return

    new_text = _gateway_token_env_rewritten(text)
    if new_text is None:
        return

    if not _atomic_write_config(cfg_path, new_text):
        ux.warn(f"could not write {cfg_path}", indent="    ")
        return

    ctx.changes.append(
        "repointed gateway.token_env from OPENCLAW_GATEWAY_TOKEN to "
        "DEFENSECLAW_GATEWAY_TOKEN in config.yaml — matches the env "
        "var the Go gateway writes on first boot, removes reliance on "
        "the resolved_token auto-detect fall-through"
    )


# ---------------------------------------------------------------------------
# Migration: 0.8.0 — Preserve 0.7.x upgrade behavior under safer defaults
# ---------------------------------------------------------------------------

_AUDIT_SINK_TLS_SECTION_KEYS: tuple[str, ...] = ("splunk_hec", "http_jsonl")
_FALSEY_YAML_BOOL_TOKENS: frozenset[str] = frozenset(("false", "no", "off", "0"))


@dataclass(frozen=True)
class _YamlKeyLine:
    indent: str
    key: str
    value: str


def _migrate_0_8_0(ctx: MigrationContext) -> None:
    """Preserve explicit/implicit 0.7.x behavior during the 0.8.0 upgrade.

    New installs should inherit the safer defaults added on this branch:
    response-layer hook failures default to fail-closed, and audit sink TLS
    verification defaults on. Existing installs are different: if a 0.7.x
    config omitted ``guardrail.hook_fail_mode`` it had fail-open behavior, and
    if a sink explicitly carried ``verify_tls: false`` it intentionally skipped
    certificate verification. This migration pins those legacy choices in the
    new explicit fields so a clean 0.7.2 -> 0.8.0 upgrade does not silently
    change runtime behavior.
    """
    _migrate_0_8_0_guardrail_runtime_json(ctx)
    _migrate_0_4_0_seed_hook_fail_mode(ctx)
    _migrate_0_8_0_preserve_legacy_audit_sink_tls(ctx)


def _migrate_0_8_0_guardrail_runtime_json(ctx: MigrationContext) -> None:
    """Fold the removed guardrail_runtime.json overlay into config.yaml."""
    cfg_path = ctx.active_config_path()
    runtime_path = os.path.join(ctx.data_dir, "guardrail_runtime.json")
    if not os.path.isfile(runtime_path):
        return
    if not os.path.isfile(cfg_path):
        ux.warn(
            f"found {runtime_path} but config.yaml is missing; gateway startup will retry migration",
            indent="    ",
        )
        return

    text = _read_config_text(cfg_path)
    if text is None:
        return
    if _guardrail_runtime_migration_is_managed(text):
        ux.warn(
            "managed_enterprise config will not consume the service-owned "
            f"legacy overlay at {runtime_path}; migrate it only through an "
            "explicit administrator-controlled config change",
            indent="    ",
        )
        return

    try:
        with open(runtime_path, encoding="utf-8") as fh:
            runtime = json.load(fh)
    except (OSError, json.JSONDecodeError) as exc:
        ux.warn(f"could not read {runtime_path}: {exc}", indent="    ")
        return
    if not isinstance(runtime, dict):
        ux.warn(f"{runtime_path} is not an object; gateway startup will retry migration", indent="    ")
        return

    if _guardrail_runtime_has_invalid_supported_values(runtime):
        ux.warn(
            f"{runtime_path} contains invalid supported values; preserving it for repair",
            indent="    ",
        )
        return
    updates = _guardrail_runtime_updates(runtime)
    if runtime and not updates:
        ux.warn(
            f"{runtime_path} contains no valid supported values; preserving it for repair",
            indent="    ",
        )
        return
    new_text = _patch_guardrail_runtime_yaml(text, updates)
    if not _guardrail_runtime_yaml_contains_updates(new_text, updates):
        ux.warn(
            f"could not verify guardrail runtime values in {cfg_path}; preserving {runtime_path}",
            indent="    ",
        )
        return
    if new_text != text and not _atomic_write_config(cfg_path, new_text):
        ux.warn(f"could not write {cfg_path}", indent="    ")
        return

    try:
        delete_file_durable(runtime_path)
    except OSError as exc:
        ux.warn(f"could not delete {runtime_path}: {exc}", indent="    ")
        return

    migrated = ", ".join(path for path, _ in updates) if updates else "no supported values"
    ctx.changes.append(f"migrated guardrail_runtime.json into config.yaml ({migrated})")


def _guardrail_runtime_migration_is_managed(config_text: str) -> bool:
    """Return whether legacy runtime state must not mutate this config.

    The service definition can pin managed mode even when an older config does
    not contain the field, so the immutable environment wins. Parsing failures
    return false here because the normal migration verification will preserve
    both files rather than write an invalid config.
    """
    pinned = os.environ.get("DEFENSECLAW_DEPLOYMENT_MODE", "").strip().lower()
    if pinned in {"managed", "managed_enterprise"}:
        return True
    try:
        parsed = yaml.safe_load(config_text) or {}
    except yaml.YAMLError:
        return False
    if not isinstance(parsed, dict):
        return False
    mode = str(parsed.get("deployment_mode") or "").strip().lower()
    return mode in {"managed", "managed_enterprise"}


def _guardrail_runtime_yaml_contains_updates(
    text: str,
    updates: list[tuple[str, str]],
) -> bool:
    try:
        parsed = yaml.safe_load(text) or {}
    except yaml.YAMLError:
        return False
    if not isinstance(parsed, dict):
        return False
    guardrail = parsed.get("guardrail")
    if not isinstance(guardrail, dict):
        return not updates
    for path, rendered in updates:
        current: object = guardrail
        for part in path.split("."):
            if not isinstance(current, dict) or part not in current:
                return False
            current = current[part]
        try:
            expected = yaml.safe_load(rendered)
        except yaml.YAMLError:
            return False
        if current != expected:
            return False
    return True


def _guardrail_runtime_updates(runtime: dict) -> list[tuple[str, str]]:
    updates: list[tuple[str, str]] = []
    if isinstance(runtime.get("mode"), str):
        mode = runtime["mode"].strip().lower()
        if mode in {"observe", "action"}:
            updates.append(("mode", mode))
    if isinstance(runtime.get("scanner_mode"), str):
        scanner_mode = runtime["scanner_mode"].strip().lower()
        if scanner_mode in {"local", "remote", "both"}:
            updates.append(("scanner_mode", scanner_mode))
    if isinstance(runtime.get("block_message"), str):
        updates.append(("block_message", _yaml_scalar(runtime["block_message"])))
    if isinstance(runtime.get("connector"), str) and runtime["connector"].strip():
        updates.append(("connector", _yaml_scalar(runtime["connector"].strip().lower())))
    if isinstance(runtime.get("hilt_enabled"), bool):
        updates.append(("hilt.enabled", "true" if runtime["hilt_enabled"] else "false"))
    if isinstance(runtime.get("hilt_min_severity"), str) and runtime["hilt_min_severity"].strip():
        updates.append(("hilt.min_severity", _yaml_scalar(runtime["hilt_min_severity"].strip().upper())))
    return updates


def _guardrail_runtime_has_invalid_supported_values(runtime: dict) -> bool:
    validators = {
        "mode": lambda value: isinstance(value, str) and value.strip().lower() in {"observe", "action"},
        "scanner_mode": lambda value: isinstance(value, str) and value.strip().lower() in {"local", "remote", "both"},
        "block_message": lambda value: isinstance(value, str),
        "connector": lambda value: isinstance(value, str) and bool(value.strip()),
        "hilt_enabled": lambda value: isinstance(value, bool),
        "hilt_min_severity": lambda value: (
            isinstance(value, str) and value.strip().upper() in {"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"}
        ),
    }
    return any(key in runtime and not validator(runtime[key]) for key, validator in validators.items())


def _patch_guardrail_runtime_yaml(text: str, updates: list[tuple[str, str]]) -> str:
    if not updates:
        return text
    eol = _line_ending(text.splitlines(keepends=True)[0]) if text else "\n"
    block_span = _find_top_level_yaml_block_body_span(text, "guardrail")
    if block_span is None:
        prefix = text if not text or text.endswith(("\n", "\r")) else text + eol
        return prefix + _render_guardrail_block_from_updates(updates, eol)

    body_start, body_end = block_span
    body = text[body_start:body_end]
    new_body = _patch_guardrail_body(body, updates, eol)
    return text[:body_start] + new_body + text[body_end:]


def _render_guardrail_block_from_updates(updates: list[tuple[str, str]], eol: str) -> str:
    simple = [(p, v) for p, v in updates if not p.startswith("hilt.")]
    hilt = [(p.removeprefix("hilt."), v) for p, v in updates if p.startswith("hilt.")]
    lines = [f"guardrail:{eol}"]
    for path, value in simple:
        lines.append(f"  {path}: {value}{eol}")
    if hilt:
        lines.append(f"  hilt:{eol}")
        for path, value in hilt:
            lines.append(f"    {path}: {value}{eol}")
    return "".join(lines)


def _patch_guardrail_body(body: str, updates: list[tuple[str, str]], eol: str) -> str:
    lines = body.splitlines(keepends=True)
    simple = [(p, v) for p, v in updates if not p.startswith("hilt.")]
    hilt = [(p.removeprefix("hilt."), v) for p, v in updates if p.startswith("hilt.")]
    direct_indent = _first_child_indent(lines, 0, "  ")
    for path, value in simple:
        _set_direct_yaml_scalar(lines, path, value, direct_indent, eol)
    if hilt:
        _patch_hilt_body(lines, hilt, direct_indent, eol)
    return "".join(lines)


def _patch_hilt_body(lines: list[str], updates: list[tuple[str, str]], direct_indent: str, eol: str) -> None:
    hilt_idx = _find_direct_yaml_key(lines, "hilt", len(direct_indent))
    if hilt_idx is None:
        if lines and not lines[-1].endswith("\n"):
            lines[-1] += eol
        lines.append(f"{direct_indent}hilt:{eol}")
        child_indent = direct_indent + "  "
        for path, value in updates:
            lines.append(f"{child_indent}{path}: {value}{eol}")
        return

    hilt_indent = _parse_yaml_key_line(lines[hilt_idx]).indent
    child_indent = _first_child_indent(lines[hilt_idx + 1 :], len(hilt_indent), hilt_indent + "  ")
    end = hilt_idx + 1
    while end < len(lines):
        child = _parse_yaml_key_line(lines[end])
        if child is not None and len(child.indent) <= len(hilt_indent):
            break
        end += 1

    body = lines[hilt_idx + 1 : end]
    for path, value in updates:
        _set_direct_yaml_scalar(body, path, value, child_indent, eol)
    lines[hilt_idx + 1 : end] = body


def _set_direct_yaml_scalar(lines: list[str], key: str, rendered_value: str, indent: str, eol: str) -> None:
    idx = _find_direct_yaml_key(lines, key, len(indent))
    if idx is None:
        if lines and not lines[-1].endswith("\n"):
            lines[-1] += eol
        lines.append(f"{indent}{key}: {rendered_value}{eol}")
        return
    lines[idx] = _replace_yaml_value(lines[idx], rendered_value)


def _find_direct_yaml_key(lines: list[str], key: str, indent_len: int) -> int | None:
    for idx, line in enumerate(lines):
        parsed = _parse_yaml_key_line(line)
        if parsed is not None and parsed.key == key and len(parsed.indent) == indent_len:
            return idx
    return None


def _first_child_indent(lines: list[str], parent_indent_len: int, fallback: str) -> str:
    for line in lines:
        parsed = _parse_yaml_key_line(line)
        if parsed is not None and len(parsed.indent) > parent_indent_len:
            return parsed.indent
    return fallback


def _replace_yaml_value(line: str, rendered_value: str) -> str:
    eol = _line_ending(line)
    body = line.rstrip("\r\n")
    comment = ""
    value_start = body.find(":") + 1
    existing_value = body[value_start:]
    if "#" in existing_value:
        before, after = existing_value.split("#", 1)
        if before.strip():
            comment = "  #" + after
    return body[:value_start] + " " + rendered_value + comment + eol


def _yaml_scalar(value: str) -> str:
    if re.match(r"^[A-Za-z0-9_.-]+$", value):
        parsed = yaml.safe_load(value)
        if isinstance(parsed, str) and parsed == value:
            return value
    return json.dumps(value)


def _migrate_0_8_0_preserve_legacy_audit_sink_tls(ctx: MigrationContext) -> None:
    """Map legacy sink ``verify_tls: false`` to ``insecure_skip_verify: true``.

    The transport model changed from an opt-in ``verify_tls`` flag to an
    opt-out ``insecure_skip_verify`` flag. Runtime code now intentionally
    ignores ``verify_tls: false`` so a new config cannot accidentally disable
    certificate verification. For upgraded configs, though, that old false
    value was an explicit operator choice. Preserve it by adding the new
    opt-out only under affected ``splunk_hec`` and ``http_jsonl`` sink blocks.

    The rewrite is line-oriented and scoped to the top-level ``audit_sinks:``
    block. It does not YAML round-trip the file, so comments, ordering, scalar
    quoting, and CRLF line endings survive.
    """
    cfg_path = ctx.active_config_path()
    if not os.path.isfile(cfg_path):
        return

    text = _read_config_text(cfg_path)
    if text is None:
        return

    block_span = _find_top_level_yaml_block_body_span(text, "audit_sinks")
    if block_span is None:
        return

    body_start, body_end = block_span
    body = text[body_start:body_end]
    new_body, inserted = _preserve_legacy_sink_tls_skip_verify_in_yaml_block(body)
    if inserted == 0:
        return

    new_text = text[:body_start] + new_body + text[body_end:]
    if new_text == text:
        return

    if not _atomic_write_config(cfg_path, new_text):
        ux.warn(f"could not write {cfg_path}", indent="    ")
        return

    ctx.changes.append(
        "preserved legacy audit_sinks TLS behavior by adding "
        f"insecure_skip_verify=true to {inserted} sink block(s) that had "
        "verify_tls=false"
    )


def _preserve_legacy_sink_tls_skip_verify_in_yaml_block(body: str) -> tuple[str, int]:
    """Insert ``insecure_skip_verify: true`` into affected sink sub-blocks."""
    lines = body.splitlines(keepends=True)
    inserted = 0
    i = 0
    while i < len(lines):
        parsed = _parse_yaml_key_line(lines[i])
        if parsed is None or parsed.key not in _AUDIT_SINK_TLS_SECTION_KEYS:
            i += 1
            continue

        section_indent_len = len(parsed.indent)
        j = i + 1
        verify_idx: int | None = None
        verify_indent = ""
        has_insecure_skip_verify = False

        while j < len(lines):
            child = _parse_yaml_key_line(lines[j])
            if child is None:
                j += 1
                continue

            child_indent_len = len(child.indent)
            if child_indent_len <= section_indent_len:
                break

            if child.key == "insecure_skip_verify":
                has_insecure_skip_verify = True
            elif child.key == "verify_tls" and verify_idx is None and _is_falsey_yaml_bool_literal(child.value):
                verify_idx = j
                verify_indent = child.indent
            j += 1

        if verify_idx is not None and not has_insecure_skip_verify:
            eol = _line_ending(lines[verify_idx])
            if not lines[verify_idx].endswith("\n"):
                lines[verify_idx] += eol
                j += 1
            lines.insert(
                verify_idx + 1,
                f"{verify_indent}insecure_skip_verify: true{eol}",
            )
            inserted += 1
            i = j + 1
            continue

        i = max(j, i + 1)

    return "".join(lines), inserted


def _parse_yaml_key_line(line: str) -> _YamlKeyLine | None:
    """Return basic key/value parts for a simple YAML mapping line."""
    body = line.rstrip("\r\n")
    stripped = body.lstrip(" \t")
    if not stripped or stripped.startswith("#"):
        return None
    match = re.match(r"(?P<key>[A-Za-z_][A-Za-z0-9_-]*)\s*:(?P<value>.*)$", stripped)
    if not match:
        return None
    return _YamlKeyLine(
        indent=body[: len(body) - len(stripped)],
        key=match.group("key"),
        value=match.group("value").strip(),
    )


def _is_falsey_yaml_bool_literal(value: str) -> bool:
    """Recognize YAML-style false values without evaluating arbitrary YAML."""
    token = value.split("#", 1)[0].strip()
    if len(token) >= 2 and token[0] == token[-1] and token[0] in ("'", '"'):
        token = token[1:-1].strip()
    return token.lower() in _FALSEY_YAML_BOOL_TOKENS


def _line_ending(line: str) -> str:
    if line.endswith("\r\n"):
        return "\r\n"
    if line.endswith("\n"):
        return "\n"
    return "\n"


# ---------------------------------------------------------------------------
# Migration: retired Desktop connector ID → devin
# ---------------------------------------------------------------------------


def _migrate_retired_desktop_connector(ctx: MigrationContext) -> None:
    """Persist the move of the retired Desktop connector ID to ``devin``.

    Both config loaders already apply the rename in memory
    (``legacy_connector.migrate_raw_config`` and the Go
    ``legacyconnector.MigrateConnectorKeys``); this step writes it to
    ``config.yaml`` so the file matches what runs. The gateway removes the
    DefenseClaw hook entries an older release left on the host on its next
    start.

    The rewrite is surgical (values and one map key, comments kept) and is
    accepted only when the result parses to exactly the migrated document;
    otherwise the migrated document is written in full. A failure never
    aborts ``defenseclaw migrate``: the in-memory rename keeps both loaders
    working.

    This is not a schema step (the loaders read both IDs at the same
    ``config_version``), so ``migrate`` runs it whenever the config still
    holds the retired ID; see :func:`_connector_roster_pending`.
    """
    try:
        _persist_retired_desktop_connector(ctx)
    except Exception as exc:  # noqa: BLE001 — never abort migrate on this step
        ux.warn(f"retired connector ID migration step failed: {exc}", indent="    ")


def _persist_retired_desktop_connector(ctx: MigrationContext) -> None:
    cfg_path = ctx.active_config_path()
    if not os.path.isfile(cfg_path):
        return
    text = _read_config_text(cfg_path)
    if text is None:
        return
    raw = yaml.safe_load(text)
    migrated, notices = legacy_connector.migrated_copy(raw, cfg_path)
    if not notices:
        return
    new_text = _rewrite_retired_desktop_connector_text(text)
    try:
        surgical_ok = new_text != text and yaml.safe_load(new_text) == migrated
    except yaml.YAMLError:
        surgical_ok = False
    if not surgical_ok:
        new_text = yaml.safe_dump(migrated, default_flow_style=False, sort_keys=False)
    if not _atomic_write_config(cfg_path, new_text):
        ux.warn(f"could not write {cfg_path}", indent="    ")
        return
    ctx.changes.extend(notices)


def _rewrite_retired_desktop_connector_text(text: str) -> str:
    """Rename the retired ID in ``claw.mode``, ``guardrail.connector``, the
    per-connector map keys (``legacy_connector.CONNECTOR_MAP_BLOCKS`` and
    ``TOP_LEVEL_CONNECTOR_MAPS``), the connector name lists
    (``legacy_connector.CONNECTOR_NAME_LISTS``), asset_policy rule
    connectors and observability route selectors, keeping every other
    byte."""
    retired = re.escape(legacy_connector.RETIRED_DESKTOP_ID)
    replacement = legacy_connector.REPLACEMENT
    for block_key, field_name in (("claw", "mode"), ("guardrail", "connector")):
        text = _replace_block_scalar_text(text, block_key, field_name, retired, replacement)

    def plan(keys: list[str]) -> tuple[dict[str, str], set[str]]:
        _, rename, dropped = legacy_connector.migrate_connector_keys("", keys)
        return rename, set(dropped)

    for block_key in legacy_connector.CONNECTOR_MAP_BLOCKS:
        text = _edit_connector_map_keys(text, block_key, plan)
    for map_key in legacy_connector.TOP_LEVEL_CONNECTOR_MAPS:
        text = _edit_top_level_map_keys(text, map_key, plan)
    for path in legacy_connector.CONNECTOR_NAME_LISTS:
        text = _replace_connector_list_text(text, path, retired, replacement)
    # asset_policy rule entries (``connector: <id>``) and observability route
    # selectors (``connectors: [...]`` lists under ``observability``).
    text = _replace_nested_scalar_text(text, "asset_policy", "connector", retired, replacement)
    text = _replace_connector_list_text(text, ("observability", "connectors"), retired, replacement)
    return text


def _replace_nested_scalar_text(text: str, block_key: str, field_name: str, value_re: str, new_value: str) -> str:
    """Replace every ``<field_name>: <value>`` line (a mapping row or a block
    list item's first row) inside the column-0 block *block_key* whose scalar
    matches *value_re* (case-insensitive, optionally quoted), keeping quotes,
    inline comments and every other byte. Flow-style mappings are left alone;
    callers compare the result with the migrated document."""
    block = _find_top_level_block(text, block_key)
    if not block:
        return text
    pattern = re.compile(
        r"(?P<prefix>^[ \t]+(?:-[ \t]+)?" + re.escape(field_name) + r":[ \t]*)(?P<quote>[\"']?)"
        + value_re
        + r"(?P=quote)(?P<suffix>[ \t]*(?:#[^\n]*)?(?:\r?\n|$))",
        flags=re.MULTILINE | re.IGNORECASE,
    )
    body = pattern.sub(
        lambda m: f"{m.group('prefix')}{m.group('quote')}{new_value}{m.group('quote')}{m.group('suffix')}",
        block.group("body"),
    )
    return text[: block.start("body")] + body + text[block.end("body") :]


def _replace_block_scalar_text(text: str, block_key: str, field_name: str, value_re: str, new_value: str) -> str:
    """Replace ``<block_key>.<field_name>`` when its scalar value matches
    *value_re* (case-insensitive, optionally quoted), keeping quotes, inline
    comments and every other byte."""
    block = _find_top_level_block(text, block_key)
    if not block:
        return text
    pattern = re.compile(
        r"(?P<prefix>^[ \t]+" + re.escape(field_name) + r":[ \t]*)(?P<quote>[\"']?)"
        + value_re
        + r"(?P=quote)(?P<suffix>[ \t]*(?:#[^\n]*)?(?:\r?\n|$))",
        flags=re.MULTILINE | re.IGNORECASE,
    )
    body = pattern.sub(
        lambda m: f"{m.group('prefix')}{m.group('quote')}{new_value}{m.group('quote')}{m.group('suffix')}",
        block.group("body"),
    )
    return text[: block.start("body")] + body + text[block.end("body") :]


def _yaml_indent_of(line: str) -> int:
    return len(line) - len(line.lstrip(" \t"))


def _yaml_is_blank(line: str) -> bool:
    return not line.strip() or line.lstrip().startswith("#")


def _edit_mapping_rows(
    lines: list[str],
    start: int,
    end: int,
    plan: Callable[[list[str]], tuple[dict[str, str], set[str]]],
) -> str | None:
    """Rename or drop the keys of the block mapping in ``lines[start:end]``.

    Returns the edited lines joined, or ``None`` when *plan* changes nothing.
    """
    children = [i for i in range(start, end) if not _yaml_is_blank(lines[i])]
    if not children:
        return None
    child = _yaml_indent_of(lines[children[0]])
    key_re = re.compile(r"^[ \t]*(?P<quote>[\"']?)(?P<key>[^:\"'#]+)(?P=quote)[ \t]*:")
    keyed = [i for i in children if _yaml_indent_of(lines[i]) == child and key_re.match(lines[i])]
    keys = {i: key_re.match(lines[i]).group("key").strip() for i in keyed}
    rename, drop_keys = plan([keys[i] for i in keyed])
    if not rename and not drop_keys:
        return None
    drop: set[int] = set()
    for row in keyed:
        key = keys[row]
        if key in drop_keys:
            stop = row + 1
            while stop < end and (_yaml_is_blank(lines[stop]) or _yaml_indent_of(lines[stop]) > child):
                stop += 1
            drop.update(range(row, stop))
        elif key in rename:
            match = key_re.match(lines[row])
            lines[row] = lines[row][: match.start("key")] + rename[key] + lines[row][match.end("key") :]
    return "".join(line for i, line in enumerate(lines) if i not in drop)


def _edit_connector_map_keys(
    text: str,
    block_key: str,
    plan: Callable[[list[str]], tuple[dict[str, str], set[str]]],
) -> str:
    """Rename or drop keys of ``<block_key>.connectors`` as *plan* decides,
    keeping every other byte.

    *plan* receives the map's keys and returns ``(rename, drop)``. Only a
    block-style ``connectors:`` mapping that is a direct child of the block is
    touched; nested selector lists of the same name and flow-style maps are
    left alone (callers verify the result and fall back to a full rewrite)."""
    block = _find_top_level_block(text, block_key)
    if not block:
        return text
    lines = block.group("body").splitlines(keepends=True)
    first = next((i for i, line in enumerate(lines) if not _yaml_is_blank(line)), None)
    if first is None:
        return text
    block_child = _yaml_indent_of(lines[first])
    header = next(
        (
            i
            for i, line in enumerate(lines)
            if _yaml_indent_of(line) == block_child and re.match(r"^[ \t]+connectors:[ \t]*(?:#[^\n]*)?\r?\n?$", line)
        ),
        None,
    )
    if header is None:
        return text
    parent = _yaml_indent_of(lines[header])
    end = header + 1
    while end < len(lines) and (_yaml_is_blank(lines[end]) or _yaml_indent_of(lines[end]) > parent):
        end += 1
    body = _edit_mapping_rows(lines, header + 1, end, plan)
    if body is None:
        return text
    return text[: block.start("body")] + body + text[block.end("body") :]


def _edit_top_level_map_keys(
    text: str,
    block_key: str,
    plan: Callable[[list[str]], tuple[dict[str, str], set[str]]],
) -> str:
    """Rename or drop keys of the column-0 block mapping ``<block_key>`` (for
    example ``connector_hooks``) as *plan* decides, keeping every other byte.
    A flow-style map is left alone (callers verify the result)."""
    block = _find_top_level_block(text, block_key)
    if not block:
        return text
    lines = block.group("body").splitlines(keepends=True)
    body = _edit_mapping_rows(lines, 0, len(lines), plan)
    if body is None:
        return text
    return text[: block.start("body")] + body + text[block.end("body") :]


def _replace_connector_list_text(text: str, path: tuple[str, ...], value_re: str, new_value: str) -> str:
    """Replace list entries matching *value_re* (case-insensitive, optionally
    quoted) in the list ``path[-1]`` inside the column-0 block ``path[0]``,
    keeping every other byte. Handles a one-line flow list and a block list.
    Entries are replaced, not deduplicated; callers compare the result with
    the migrated document and fall back to a full rewrite when they differ."""
    block = _find_top_level_block(text, path[0])
    if not block:
        return text
    lines = block.group("body").splitlines(keepends=True)
    header_re = re.compile(r"^(?P<head>[ \t]+" + re.escape(path[-1]) + r":)(?P<rest>[^\r\n]*)")
    flow_re = re.compile(
        r"(?P<lead>[\[,][ \t]*)(?P<quote>[\"']?)" + value_re + r"(?P=quote)(?=[ \t]*[,\]])",
        flags=re.IGNORECASE,
    )
    item_re = re.compile(
        r"^(?P<prefix>[ \t]*-[ \t]+)(?P<quote>[\"']?)"
        + value_re
        + r"(?P=quote)(?P<suffix>[ \t]*(?:#[^\r\n]*)?\r?\n?)$",
        flags=re.IGNORECASE,
    )
    changed = False
    index = 0
    while index < len(lines):
        header = header_re.match(lines[index])
        index += 1
        if not header:
            continue
        rest = header.group("rest")
        if "[" in rest:
            new_rest = flow_re.sub(lambda m: f"{m.group('lead')}{m.group('quote')}{new_value}{m.group('quote')}", rest)
            if new_rest != rest:
                line = lines[index - 1]
                lines[index - 1] = line[: header.start("rest")] + new_rest + line[header.end("rest") :]
                changed = True
            continue
        indent = _yaml_indent_of(lines[index - 1])
        while index < len(lines):
            line = lines[index]
            if not _yaml_is_blank(line):
                level = _yaml_indent_of(line)
                if level < indent or (level == indent and not line.lstrip().startswith("-")):
                    break
                item = item_re.match(line)
                if item:
                    quote = item.group("quote")
                    lines[index] = f"{item.group('prefix')}{quote}{new_value}{quote}{item.group('suffix')}"
                    changed = True
            index += 1
    if not changed:
        return text
    return text[: block.start("body")] + "".join(lines) + text[block.end("body") :]


# ---------------------------------------------------------------------------
# Migration: drop connectors this release does not ship
# ---------------------------------------------------------------------------


def _migrate_connector_roster(ctx: MigrationContext) -> None:
    """Connector name changes: rename the retired Desktop ID first (so it is
    already ``devin``), then drop any name this release does not ship.

    Not a schema step: ``migrate`` runs it whenever
    :func:`_connector_roster_pending` finds work, at any ``config_version``.
    """
    _migrate_retired_desktop_connector(ctx)
    _migrate_unshipped_connectors(ctx)
    _persist_removed_connector_settings(ctx)


def _removed_connector_settings_pending(raw: object) -> bool:
    """Include retired-only telemetry even when the roster is already current."""
    if not isinstance(raw, dict):
        return False
    from defenseclaw.config import _drop_retired_connector_settings

    cleaned = copy.deepcopy(raw)
    _drop_retired_connector_settings(cleaned, emit_warning=False)
    return cleaned != raw


def _persist_removed_connector_settings(ctx: MigrationContext) -> None:
    """Persist the loader's restrictive retired cleanup with an exact backup."""
    from defenseclaw.config_writer import hold_lock

    path = ctx.active_config_path()
    with hold_lock(path, timeout_s=None):
        if not os.path.isfile(path):
            return
        if os.path.islink(path):
            raise MigrationError(f"refusing removed connector cleanup through a symlink at {path}")
        with open(path, "rb") as source:
            original = source.read()
        raw = yaml.safe_load(original)
        if not _removed_connector_settings_pending(raw):
            return
        from defenseclaw.config import _drop_retired_connector_settings

        cleaned = copy.deepcopy(raw)
        _drop_retired_connector_settings(cleaned, emit_warning=False)
        updated = yaml.safe_dump(cleaned, default_flow_style=False, sort_keys=False)
        # A full YAML rewrite loses comments and formatting. Keep the exact
        # source, including those operator edits, before replacing the file.
        backup = f"{path}.retired-connector-{secrets.token_hex(8)}.bak"
        try:
            fd = os.open(backup, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            try:
                set_file_mode(fd, backup, 0o600, set_owner=True)
                with os.fdopen(fd, "wb") as saved:
                    fd = -1
                    saved.write(original)
                    saved.flush()
                    os.fsync(saved.fileno())
            finally:
                if fd >= 0:
                    os.close(fd)
        except OSError as exc:
            raise MigrationError(f"could not save config before removed connector cleanup: {exc}") from exc
        if not _atomic_write_config(path, updated):
            raise MigrationError(f"could not persist removed connector cleanup in {path}; original at {backup}")
    ctx.changes.append(
        f"removed retired connector settings and retired-only telemetry destinations from config.yaml; original at {backup}"
    )


def _connector_roster_pending(config_path: str, data_dir: str) -> bool:
    """Report whether ``config_path`` still names the retired Desktop
    connector ID or a connector this release does not ship."""
    text = _read_config_text(config_path) if os.path.isfile(config_path) else None
    if text is None:
        return False
    try:
        raw = yaml.safe_load(text)
    except yaml.YAMLError:
        return False
    if legacy_connector.migrated_copy(raw, config_path)[1]:
        return True
    if _removed_connector_settings_pending(raw):
        return True
    try:
        return bool(_unshipped_connector_names(raw, data_dir))
    except RuntimeError:
        return False


_REMOVED_CONNECTORS_DOC = (
    "see Upgrade → Renamed and removed connectors "
    "(https://cisco-ai-defense.github.io/defenseclaw/docs/get-started/upgrade/#renamed-and-removed-connectors)"
)


def _migrate_unshipped_connectors(ctx: MigrationContext) -> None:
    """Drop connector names this release does not ship from ``config.yaml``.

    A connector an older release shipped and this one removed stays named in
    ``guardrail.connectors`` / ``guardrail.connector`` / ``claw.mode`` after
    an upgrade, and the gateway refuses to boot while config names a
    connector it cannot resolve, leaving every other connector on the host
    unprotected. This step removes such names without knowing them: a name is
    unshipped when it is neither a built-in connector
    (``connector_paths.KNOWN_CONNECTORS``) nor declared by a plugin directory
    under ``plugin_dir``. The primary and ``claw.mode`` mirror move to the
    first remaining connector.

    When no shipped connector would remain, the file is left unchanged and
    the operator is told to choose one: defaulting to another connector
    silently would be worse than the loud boot failure. The agent's own
    config files are never touched (the gateway removes DefenseClaw's hook
    scripts for the dropped names on its next start). A failure never aborts
    ``defenseclaw migrate``.
    """
    try:
        _drop_unshipped_connectors(ctx)
    except Exception as exc:  # noqa: BLE001 — never abort migrate on this step
        ux.warn(f"unshipped connector cleanup step failed: {exc}", indent="    ")


def _shipped_connector_names(raw: dict, data_dir: str) -> tuple[set[str], bool]:
    """Return ``(shipped names, open_ended)``.

    *open_ended* is true while ``plugin_dir`` holds a plugin manifest the
    gateway would load: the gateway registers that plugin under the name its
    code reports, which need not match the directory or manifest name, so no
    name can be ruled out without loading it. Raises RuntimeError when the
    plugin directory cannot be read.
    """
    from defenseclaw.connector_paths import KNOWN_CONNECTORS, scan_plugin_connectors

    plugin_dir = raw.get("plugin_dir") if isinstance(raw.get("plugin_dir"), str) else ""
    plugin_dir = (plugin_dir or "").strip() or os.path.join(data_dir, "plugins")
    try:
        declared, open_ended = scan_plugin_connectors(plugin_dir)
    except OSError as exc:
        # Cannot tell which plugins exist: treat nothing as unshipped.
        raise RuntimeError(f"cannot read plugin directory {plugin_dir}: {exc}") from exc
    return set(KNOWN_CONNECTORS) | declared, open_ended


def _configured_connector_fields(raw: dict) -> tuple[dict, dict, str, str]:
    """``(guardrail, guardrail.connectors, guardrail.connector, claw.mode)``
    from a parsed config, each empty when absent or of the wrong type."""
    guardrail = raw.get("guardrail") if isinstance(raw.get("guardrail"), dict) else {}
    claw = raw.get("claw") if isinstance(raw.get("claw"), dict) else {}
    connectors = guardrail.get("connectors") if isinstance(guardrail.get("connectors"), dict) else {}
    primary = guardrail.get("connector") if isinstance(guardrail.get("connector"), str) else ""
    mode = claw.get("mode") if isinstance(claw.get("mode"), str) else ""
    return guardrail, connectors, primary, mode


# ``defenseclaw-gateway connector verify`` exits 2, naming "unknown
# connector", for a name its registry (built-in and loaded plugins) cannot
# resolve and no plugin directory declares.
_GATEWAY_UNKNOWN_CONNECTOR_EXIT = 2


def _gateway_reports_unknown_connector(gateway_binary: str, name: str, data_dir: str) -> bool:
    """Ask *gateway_binary* whether it can resolve connector *name*. Only an
    explicit "unknown connector" verdict returns True; any other outcome
    (a launch failure, a time-out, residue, a config it cannot read) keeps
    the name, as when no gateway is given."""
    try:
        proc = subprocess.run(
            [gateway_binary, "connector", "verify", "--connector", name, "--data-dir", data_dir],
            capture_output=True,
            encoding="utf-8",
            errors="replace",
            timeout=60,
        )
    except (OSError, subprocess.SubprocessError):
        return False
    return proc.returncode == _GATEWAY_UNKNOWN_CONNECTOR_EXIT and "unknown connector" in (proc.stderr or "")


def _unshipped_predicate(raw: dict, data_dir: str, gateway_binary: str | None = None) -> Callable[[object], bool]:
    """Return a test for connector names this release does not ship. Raises
    RuntimeError when the plugin directory cannot be read.

    While ``plugin_dir`` holds a plugin the gateway could load, a name no
    built-in connector or plugin directory declares may still be the name
    that plugin registers. Offline such a name is kept; with *gateway_binary*
    (the staged gateway the installer passes to ``migrate --check``) the
    gateway is asked, and a name it reports unknown is unshipped."""
    from defenseclaw.connector_contracts import normalize_connector

    shipped, open_ended = _shipped_connector_names(raw, data_dir)
    verdicts: dict[str, bool] = {}

    def unshipped(name: object) -> bool:
        value = normalize_connector(str(name or ""))
        if not value or value in shipped or legacy_connector.is_retired(value):
            return False
        if not open_ended:
            return True
        if not gateway_binary:
            return False
        if value not in verdicts:
            verdicts[value] = _gateway_reports_unknown_connector(gateway_binary, value, data_dir)
        return verdicts[value]

    return unshipped


def _unshipped_connector_names(raw: object, data_dir: str) -> list[str]:
    """Connector names ``raw`` configures that this release does not ship."""
    if not isinstance(raw, dict):
        return []
    _guardrail, connectors, primary, mode = _configured_connector_fields(raw)
    unshipped = _unshipped_predicate(raw, data_dir)
    return sorted({*(str(key) for key in connectors if unshipped(key)), *(n.strip() for n in (primary, mode) if unshipped(n))})


def _unshipped_roster(
    raw: dict, data_dir: str, gateway_binary: str | None = None
) -> tuple[list[str], list[str], list[str]]:
    """``(unshipped names, remaining shipped names, removable names)`` for a
    parsed config. *removable* are the unshipped names ``setup remove``
    accepts (``guardrail.connectors`` keys, or the primary when that map is
    empty). Raises RuntimeError when the plugin directory cannot be read."""
    _guardrail, connectors, primary, mode = _configured_connector_fields(raw)
    unshipped = _unshipped_predicate(raw, data_dir, gateway_binary)
    names = sorted(
        {*(str(key) for key in connectors if unshipped(key)), *(n.strip() for n in (primary, mode) if unshipped(n))}
    )
    remaining = sorted(str(key) for key in connectors if not unshipped(key))
    if not connectors and primary and not unshipped(primary):
        remaining = [primary.strip()]
    if connectors:
        removable = sorted(str(key) for key in connectors if unshipped(key))
    else:
        removable = [primary.strip()] if primary and unshipped(primary) else []
    return names, remaining, removable


# ``defenseclaw setup remove`` first shipped in 0.7.0.
_SETUP_REMOVE_SINCE = (0, 7, 0)


def _version_before(version: str, floor: tuple[int, ...]) -> bool:
    """Report whether *version* (``X.Y.Z``, an optional ``v`` and suffix) is
    older than *floor*; an unknown or unparsable version is not."""
    match = re.match(r"^\s*v?(\d+)\.(\d+)(?:\.(\d+))?", version or "")
    if not match:
        return False
    parsed = tuple(int(part or 0) for part in match.groups())
    return parsed < floor


def _remove_or_replace_hint(removable: list[str], *, force: bool, can_remove: bool = True) -> str:
    setup = "`defenseclaw setup <connector>`"
    if not can_remove:
        return f"set up a supported connector ({setup}) or edit config.yaml so it names one"
    if not removable:
        return f"set up a supported connector ({setup})"
    flags = " --yes --force" if force else " --yes"
    remove = " and ".join(f"`defenseclaw setup remove {name}{flags}`" for name in removable)
    return f"remove it ({remove}) or set up another connector ({setup})"


# DefenseClaw guards OpenCode V2 only since this release (#1373); earlier
# releases guard V1 only. Remove both checks with the 1.0.x upgrade path.
_OPENCODE_V2_SINCE = (1, 0, 6)
_OPENCODE_V2_INSTALL = "npm uninstall -g opencode-ai && npm install -g @opencode/cli@2.2"


def _opencode_configured(data_dir: str) -> bool:
    """Whether this per-user install guards OpenCode (managed installs are the administrator's)."""
    from defenseclaw import config as config_module

    try:
        cfg = config_module.load(data_dir=data_dir)
        if config_module._is_managed_enterprise_mode(getattr(cfg, "deployment_mode", "")) or (
            config_module._is_managed_enterprise_mode(os.environ.get(config_module.DEPLOYMENT_MODE_ENV))
        ):
            return False
        return "opencode" in cfg.active_connectors()
    except Exception:  # noqa: BLE001 - an unreadable config is reported by the other checks
        return False


def _installed_opencode(data_dir: str) -> tuple[str, str] | None:
    """``(raw_version, executable)`` of the OpenCode this account runs now, or None.

    The fresh discovery probe setup and the gateway's version check use
    (rel-1-0-6 GAP-0040: the setup trusted-prefix selection alone missed an
    npm prefix such as /opt/agents or ~/.npm-global, so the checks did
    nothing). It never writes the discovery cache.
    """
    from defenseclaw.inventory import agent_discovery

    try:
        disc = agent_discovery.discover_with_probes(
            ["opencode"], use_cache=False, refresh=True, data_dir=data_dir, persist_cache=False,
        )
        signal = disc.agents.get("opencode")
    except Exception:  # noqa: BLE001 - no answer is no refusal; the gateway start still checks
        return None
    if signal is None or not signal.installed or not (signal.version or "").strip():
        return None
    return signal.version, signal.binary_path


def _check_opencode_v2(data_dir: str, version: str) -> None:
    """Fail ``migrate --check`` while the guarded OpenCode is V1 (rel-1-0-6 GAP-0021).

    This release's gateway refuses OpenCode V1, so the upgrade would roll back
    and leave the earlier gateway stopped: OpenCode then ran unguarded. Before
    the swap the earlier install still runs and guards V1, so stop here.
    """
    if not _opencode_configured(data_dir):
        return
    found = _installed_opencode(data_dir)
    if found is None:
        return
    from defenseclaw.connector_contracts import opencode_requires_v2_upgrade

    raw, executable = found
    if not opencode_requires_v2_upgrade(raw):
        return
    raise MigrationError(
        f"OpenCode {raw.strip() or '(unknown version)'} at {executable} is OpenCode V1, and DefenseClaw {version} "
        "guards OpenCode V2 only; nothing was changed, and the DefenseClaw you have keeps guarding it. Install "
        f"OpenCode V2 ({_OPENCODE_V2_INSTALL}), then upgrade again. To upgrade without OpenCode instead, run "
        "'defenseclaw setup remove opencode' first."
    )


def _opencode_v2_in_known_places(data_dir: str) -> tuple[str, str] | None:
    """``(version, path)`` of an OpenCode V2 this account has outside the caller's PATH, or None.

    Reads files only; nothing runs. Two sources: the binary the discovery
    record of this install (written by setup) names, if it is still there, and
    the ``@opencode/cli`` package metadata under the usual npm prefixes (the
    account's home, version managers, Homebrew and the machine prefixes
    below ``/opt``).
    """
    import glob
    import json

    from defenseclaw.connector_contracts import normalize_agent_version

    try:
        with open(os.path.join(data_dir, "agent_discovery.json"), encoding="utf-8") as fh:
            recorded = json.load(fh)["agents"]["opencode"]
        binary = str(recorded.get("binary_path") or "")
        version = str(recorded.get("version") or "")
        if (
            recorded.get("installed") is True
            and binary
            and os.path.exists(binary)
            and normalize_agent_version(version).split(".", 1)[0] == "2"
        ):
            return version, binary
    except (OSError, ValueError, KeyError, AttributeError, TypeError):
        pass
    home = os.path.expanduser("~")
    prefixes = [
        os.path.join(home, ".npm-global"),
        os.path.join(home, ".local"),
        os.path.join(home, "npm"),
        "/usr/local",
        "/usr",
        "/opt/homebrew",
        "/home/linuxbrew/.linuxbrew",
        *sorted(glob.glob(os.path.join(home, ".nvm", "versions", "node", "*")))[:16],
        *sorted(glob.glob("/opt/*"))[:64],
    ]
    appdata = os.environ.get("APPDATA", "")
    if appdata:
        prefixes.append(os.path.join(appdata, "npm"))
    for prefix in prefixes:
        for modules in (os.path.join(prefix, "lib", "node_modules"), os.path.join(prefix, "node_modules")):
            meta = os.path.join(modules, "@opencode", "cli", "package.json")
            try:
                with open(meta, encoding="utf-8") as fh:
                    version = str(json.load(fh).get("version") or "")
            except (OSError, ValueError, AttributeError):
                continue
            if normalize_agent_version(version).split(".", 1)[0] == "2":
                return version, os.path.dirname(meta)
    return None


def check_box_rollback(data_dir: str, back_to: str, *, config_path: str | None = None) -> None:
    """Refuse an older release while any Box state may still need this one.

    The older installer cannot inspect Box records. Both its rollback and
    downgrade preflights inspect the default root, the record index and the
    configured custom root before changing files. Unknown state refuses.
    """
    try:
        needs_check = needs_box_preflight(back_to)
    except ValueError as exc:
        raise MigrationError("Box downgrade safety cannot be checked for an invalid target version.") from exc
    if not needs_check:
        return

    data_dir = os.path.realpath(os.path.expanduser(data_dir))
    roots = [os.path.join(data_dir, "sandbox", name) for name in ("box-records", "box")]
    default_config_path = os.path.join(data_dir, "config.yaml")
    override = os.environ.get("DEFENSECLAW_CONFIG")
    configs: dict[str, tuple[str, bool]] = {}
    candidates = [(default_config_path, False)]
    if override:
        candidates.append((override, True))
    if config_path:
        candidates.append((config_path, os.path.realpath(os.path.expanduser(config_path)) != default_config_path))
    for path, required in candidates:
        physical = os.path.realpath(os.path.expanduser(path))
        # Passing the active default path from the shim does not make a new
        # install's missing config an error. An override is required.
        old = configs.get(physical)
        configs[physical] = (path, required or old is not None and old[1])
    for path, required in configs.values():
        custom = _box_configured_root(path, required)
        if custom:
            roots.append(custom)

    for root in roots:
        state = box_state_root(root)
        if state in ("missing", "empty"):
            continue
        if state == "linked":
            raise MigrationError("Box state cannot be checked; a state path is a symbolic link. Nothing was changed.")
        if state == "invalid":
            raise MigrationError("Box state cannot be checked; a state path is not a directory. Nothing was changed.")
        if state == "unreadable":
            raise MigrationError("Box state cannot be checked; a state directory is unreadable. Nothing was changed.")
        if state == "present":
            raise MigrationError(
                f"DefenseClaw {back_to} cannot manage Box state here; nothing was changed. "
                "Inspect the Box records and data directory (or run 'defenseclaw sandbox list'), "
                "stop and delete any Box sandbox with 'defenseclaw sandbox stop NAME' and "
                "'defenseclaw sandbox delete NAME', then remove any remaining or incomplete Box state before trying again."
            )


def _box_configured_root(config_path: str, required: bool) -> str | None:
    """Read one possible config; an unknown custom Box root cannot pass."""
    try:
        with open(os.path.expanduser(config_path), encoding="utf-8") as stream:
            parsed = yaml.safe_load(stream)
    except FileNotFoundError as exc:
        if required:
            raise MigrationError("Box state cannot be checked; the selected configuration is missing. Nothing was changed.") from exc
        return None
    except (OSError, ValueError, RecursionError, yaml.YAMLError) as exc:
        raise MigrationError("Box state cannot be checked; the configuration is unreadable. Nothing was changed.") from exc
    if parsed is None:
        parsed = {}
    if not isinstance(parsed, Mapping):
        raise MigrationError("Box state cannot be checked; the configuration is invalid. Nothing was changed.")
    sandbox = parsed.get("sandbox")
    if sandbox is None:
        sandbox = {}
    if not isinstance(sandbox, Mapping):
        raise MigrationError("Box state cannot be checked; the sandbox configuration is invalid. Nothing was changed.")
    box = sandbox.get("box")
    if box is None:
        box = {}
    if not isinstance(box, Mapping):
        raise MigrationError("Box state cannot be checked; the Box configuration is invalid. Nothing was changed.")
    custom = box.get("data_dir")
    if custom is not None and custom != "":
        if not isinstance(custom, str) or "\x00" in custom or not os.path.isabs(os.path.expanduser(custom)):
            raise MigrationError("Box state cannot be checked; its data directory is invalid. Nothing was changed.")
        return os.path.expanduser(custom)
    return None


def check_rollback_prerequisites(data_dir: str, back_to: str, *, downgrade: bool = False,
                                 config_path: str | None = None) -> None:
    """Run every older-release safety preflight through one entry point."""
    check_box_rollback(data_dir, back_to, config_path=config_path)
    check_opencode_rollback(data_dir, back_to, downgrade=downgrade)


def check_opencode_rollback(data_dir: str, back_to: str, *, downgrade: bool = False) -> None:
    """Refuse a move to a release that cannot guard the OpenCode V2 here (rel-1-0-6 GAP-0028).

    Such a release's gateway does not start with OpenCode V2 (the rollback
    undid itself with an unrelated message), and OpenCode V2 cannot load its
    plugin, so it would run unguarded. *downgrade*: the move is
    ``defenseclaw upgrade --version`` (or an installer run for an older
    release), which keeps this install's configuration, so removing OpenCode
    from it first is a way through (rel-1-0-6 GAP-0128).
    """
    if not _version_before(back_to, _OPENCODE_V2_SINCE) or not _opencode_configured(data_dir):
        return
    from defenseclaw.connector_contracts import normalize_agent_version

    # The caller's PATH is not the agent's: a V2 in an npm prefix that this
    # shell does not have on PATH still runs unguarded under the earlier
    # release (rel-1-0-6 GAP-0067), so the known install places count too.
    raw = ""
    found = _installed_opencode(data_dir)
    if found is not None and normalize_agent_version(found[0]).split(".", 1)[0] == "2":
        raw = found[0]
    else:
        elsewhere = _opencode_v2_in_known_places(data_dir)
        raw = elsewhere[0] if elsewhere else ""
    if not raw:
        return
    reason = f"DefenseClaw {back_to} guards OpenCode V1 only and the OpenCode here is V2 ({raw.strip()})"
    # DefenseClaw reads the OpenCode it recorded at setup; until a refresh it
    # still sees V2 after the swap and refuses again (GAP-0154).
    put_back = (
        "put OpenCode V1 back first (npm uninstall -g @opencode/cli && npm install -g opencode-ai@1.18), "
        "then run 'defenseclaw agent discover --refresh' so DefenseClaw sees it"
    )
    if downgrade:
        raise MigrationError(
            f"{reason}: OpenCode would run unguarded. To downgrade, {put_back}, or stay on "
            "this release. To downgrade without OpenCode instead, run 'defenseclaw setup remove opencode' first."
        )
    raise MigrationError(
        f"{reason}: its gateway would not start, and OpenCode would run unguarded; nothing was changed. The "
        "rollback restores that release's own configuration, so removing OpenCode here does not help: to roll "
        f"back, {put_back}, or stay on this release."
    )


def _check_connector_roster(
    config_path: str,
    data_dir: str,
    version: str,
    *,
    gateway_binary: str | None = None,
    from_version: str = "",
) -> None:
    """Fail ``migrate --check`` when no configured connector would remain.

    The installer runs the check before it swaps anything. Upgrading anyway
    would leave config.yaml naming only connectors the new gateway cannot
    load, so the new gateway would not start (and the installer would roll
    back a running install). The fix has to happen on the installed release,
    so the message gives commands that release accepts: ``setup remove``
    refuses the last connector there without ``--force``, and releases
    before 0.7.0 (*from_version*) have no ``setup remove``. With
    *gateway_binary* the staged gateway settles names a loadable plugin
    might register.
    """
    text = _read_config_text(config_path) if os.path.isfile(config_path) else None
    if text is None:
        return
    try:
        raw = yaml.safe_load(text)
    except yaml.YAMLError:
        return
    if not isinstance(raw, dict):
        return
    # The roster step renames the retired Desktop ID before it drops names.
    raw, _notices = legacy_connector.migrated_copy(raw)
    try:
        names, remaining, removable = _unshipped_roster(raw, data_dir, gateway_binary)
    except RuntimeError:
        return
    if not names or remaining:
        return
    listed = ", ".join(repr(n) for n in names)
    hint = _remove_or_replace_hint(
        removable, force=True, can_remove=not _version_before(from_version, _SETUP_REMOVE_SINCE)
    )
    raise MigrationError(
        f"connector {listed} is not shipped by DefenseClaw {version} and no other connector is configured, "
        f"so the gateway could not start after the upgrade; nothing was changed. With the DefenseClaw you have "
        f"now, {hint}, then upgrade again; {_REMOVED_CONNECTORS_DOC}"
    )


def _drop_unshipped_connectors(ctx: MigrationContext) -> None:
    cfg_path = ctx.active_config_path()
    if not os.path.isfile(cfg_path):
        return
    text = _read_config_text(cfg_path)
    if text is None:
        return
    raw = yaml.safe_load(text)
    if not isinstance(raw, dict):
        return
    guardrail, connectors, primary, mode = _configured_connector_fields(raw)
    unshipped = _unshipped_predicate(raw, ctx.data_dir)
    dropped_keys = [str(key) for key in connectors if unshipped(key)]
    names, remaining, removable = _unshipped_roster(raw, ctx.data_dir)
    if not names:
        return
    listed = ", ".join(repr(n) for n in names)
    if not remaining:
        message = (
            f"connector {listed} is not shipped by this release and is the only connector configured; "
            f"config.yaml was left unchanged and the gateway will not start until you "
            f"{_remove_or_replace_hint(removable, force=False)}; {_REMOVED_CONNECTORS_DOC}"
        )
        ux.warn(message, indent="    ")
        ctx.changes.append(message)
        return
    new_primary = primary.strip() if primary and not unshipped(primary) else remaining[0]
    migrated = copy.deepcopy(raw)
    if dropped_keys:
        migrated["guardrail"]["connectors"] = {
            key: value for key, value in connectors.items() if str(key) not in dropped_keys
        }
    if primary and unshipped(primary):
        migrated["guardrail"]["connector"] = new_primary
    if mode and unshipped(mode):
        migrated["claw"]["mode"] = new_primary

    new_text = text
    if primary and unshipped(primary):
        new_text = _replace_block_scalar_text(new_text, "guardrail", "connector", re.escape(primary.strip()), new_primary)
    if mode and unshipped(mode):
        new_text = _replace_block_scalar_text(new_text, "claw", "mode", re.escape(mode.strip()), new_primary)
    drop = set(dropped_keys)
    new_text = _edit_connector_map_keys(new_text, "guardrail", lambda keys: ({}, {k for k in keys if k in drop}))
    try:
        surgical_ok = new_text != text and yaml.safe_load(new_text) == migrated
    except yaml.YAMLError:
        surgical_ok = False
    if not surgical_ok:
        new_text = yaml.safe_dump(migrated, default_flow_style=False, sort_keys=False)
    if not _atomic_write_config(cfg_path, new_text):
        ux.warn(f"could not write {cfg_path}", indent="    ")
        return
    ctx.changes.append(
        f"removed connector {listed} (not shipped by this release) from config.yaml; primary connector is "
        f"{new_primary!r}. {_unshipped_agent_config_note(names)}; {_REMOVED_CONNECTORS_DOC}"
    )


def _unshipped_agent_config_note(names: list[str]) -> str:
    """What happens to the agents' own config files of the connectors dropped from config.yaml.

    until 1.1: the teardown of OpenHands and OmniGent (removed in 1.0.5)
    removes the entries DefenseClaw wrote in their configs and keeps the
    rest; any other unshipped name keeps its agent config as it is.
    """
    removed = [n for n in names if removed_connectors.is_removed(n)]
    others = [n for n in names if not removed_connectors.is_removed(n)]
    if not others:
        return "DefenseClaw removes only the entries it wrote in those agents' config files"
    if not removed:
        return "DefenseClaw did not change those agents' config files"
    return (
        f"DefenseClaw removes only the entries it wrote for {', '.join(repr(n) for n in removed)} and did not "
        f"change the config files of {', '.join(repr(n) for n in others)}"
    )


# ---------------------------------------------------------------------------
# Migration registry
# ---------------------------------------------------------------------------


# Ordered list of (version, description, callable). Each callable
# takes a :class:`MigrationContext` and mutates it (appending to
# ctx.changes) on a successful step.
MIGRATIONS: list[tuple[str, str, Callable[[MigrationContext], None]]] = [
    ("0.3.0", "Remove legacy model provider entries from openclaw.json", _migrate_0_3_0),
    (
        "0.4.0",
        "Connector architecture v3 — token bootstrap, perm tighten, "
        "legacy codex env cleanup, OTel enum normalize, active-connector "
        "seed, hook fail-mode default surface",
        _migrate_0_4_0,
    ),
    (
        "0.5.0",
        "Purge stale flat-layout policy bundle that blocked HILT prompt-stage "
        "confirmations; strip retired guardrail.{codex,claudecode}_enforcement_enabled "
        "keys (LLM proxy data path for Codex / Claude Code removed; enforcement "
        "now routed through the agent's native hook bus via guardrail.mode=action) "
        "— see _migrate_0_5_0 docstring",
        _migrate_0_5_0,
    ),
    (
        # Ships in the 0.7.0 release. The function name deliberately
        # does NOT mention a version so re-keying here at merge time
        # (if a different version is cut) needs no rename.
        "0.7.0",
        "Repoint legacy gateway.token_env=OPENCLAW_GATEWAY_TOKEN in config.yaml "
        "to the canonical DEFENSECLAW_GATEWAY_TOKEN so the Python CLI and the Go "
        "gateway agree on the env var name (closes the 'gateway token unavailable' "
        "trip the runtime fall-through in GatewayConfig.resolved_token already masks) "
        "— see _migrate_gateway_token_env_realign docstring",
        _migrate_gateway_token_env_realign,
    ),
    (
        "0.8.0",
        "Preserve 0.7.x upgrade behavior under safer 0.8.0 defaults: seed "
        "guardrail.hook_fail_mode=open for existing configs that omitted it "
        "and map legacy audit_sinks verify_tls=false to "
        "insecure_skip_verify=true",
        _migrate_0_8_0,
    ),
    (
        # Forward-keyed to the hard-cut release after the 0.8.4 controller
        # bridge.  The bridge must ship first so every supported platform runs
        # this mandatory conversion under a controller that treats migration,
        # service-start, and health failures as fatal.  The upgrade manifest
        # deliberately omits this row until the release workflow stamps the
        # checkout to 0.8.5.
        "0.8.5",
        "Convert the observability configuration to config v8, check it "
        "with the installed gateway, and activate it (all or nothing)",
        _migrate_observability_v8,
    ),
]


# ---------------------------------------------------------------------------
# defenseclaw migrate
# ---------------------------------------------------------------------------

# Steps that move config.yaml from ``config_version`` N to N+1, keyed by N.
# 8 -> 9 is the single-source-of-truth migration. Adding a key only needs a
# loader default; renaming or
# removing one needs a step here plus a bump of
# ``config.CURRENT_CONFIG_VERSION`` and the Go gateway's
# MaxSupportedConfigVersion.
def _migrate_config_v9(ctx: MigrationContext) -> None:
    """config_version 8 -> 9: config.yaml becomes the single source of truth.

    The one implementation is Go (``defenseclaw-gateway config migrate --to
    9``, ``internal/config/migrate_v9.go``): it moves data.json admission and
    guardrail values, the *_actions keys, rule_pack_dir, the v8 scanner keys,
    update_check, a leftover privacy section and the operator block/allow
    rows of audit.db into config.yaml, keeps ``config.yaml.v8.bak`` and
    writes ``migration-v9.json``.
    """
    from defenseclaw.config_inspect import ConfigInspectError, migrate_config_v9

    config_path = os.path.abspath(os.path.expanduser(ctx.active_config_path()))
    try:
        result = migrate_config_v9(config_path=config_path)
    except ConfigInspectError as exc:
        raise MigrationError(f"the config_version 9 migration failed: {exc}") from exc
    record = result.get("record") or {}
    moved = len(record.get("moved") or [])
    conflicts = len(record.get("conflicts") or [])
    if result.get("migrated"):
        ctx.changes.append(
            f"moved {moved} policy values into config.yaml (config_version 9); {conflicts} conflicts "
            f"recorded in {os.path.join(os.path.dirname(config_path), 'migration-v9.json')}"
        )
        # GAP-1225: these custom rules blocked a tool call on 0.8.x with their
        # pattern alone; with no expression they only record it in 1.0.
        detection_only = [
            rule for rule in record.get("detection_only_rules") or [] if isinstance(rule, str) and rule.isprintable()
        ]
        if detection_only:
            ux.warn(
                f"{len(detection_only)} custom rule(s) now detection-only for tool calls: "
                f"{', '.join(detection_only)}; add an expression, see policies/rules",
                indent="    ",
            )
        # GAP-1358: a custom pack whose 1.0 copy could not be made is pinned
        # as it is, and its pattern-only rules no longer block a tool call.
        for failure in record.get("rule_pack_rebase_failures") or []:
            if isinstance(failure, str) and failure.isprintable():
                ux.warn(failure, indent="    ")
        # GAP-1399: a Rego module read a data.json key of the operator's that
        # 1.0 does not load; the rules that read it are no longer enforced.
        for lost in record.get("unenforced_rego_data") or []:
            if isinstance(lost, str) and lost.isprintable():
                ux.warn(lost, indent="    ")
        # GAP-1314/GAP-1344: name each rule of the operator's the rebase kept
        # blocking (a renamed built-in by both IDs), and the ones that block
        # less than on 0.8.x.
        changed = [line for kind, line in migrated_rule_lines(record) if kind != "detection-only" or " (your edited " in line]
        if changed:
            ux.warn(f"{len(changed)} rule(s) of your custom pack changed by the 1.0 upgrade (see migration-v9.json):",
                    indent="    ")
            for line in changed:
                ux.warn(line, indent="      ", marker="-")
        # GAP-1339: 1.0 refuses two rule files of one category, which 0.8.x
        # took; the 1.0 copy of the pack merged them.
        for merge in record.get("rule_file_merges") or []:
            if isinstance(merge, str) and merge.isprintable():
                ctx.changes.append(f"rule pack {merge}")
        # GAP-0268: 1.0 refuses a rule without tags, which 0.8.x took; the
        # 1.0 copy of the pack gave each the tag custom.
        for tagged in record.get("tagged_rules") or []:
            if isinstance(tagged, str) and tagged.isprintable():
                ctx.changes.append(f"rule pack {tagged}")
        # MCP servers already configured keep running after the upgrade; the
        # gateway records their baselines at its first start (GAP-1227). Name
        # the ones a block entry keeps blocked.
        blocked = sorted({
            str(move.get("value")) for move in record.get("moved") or []
            if move.get("to") == "asset_policy.mcp.denied" and move.get("value")
        })
        if blocked:
            ctx.changes.append(f"MCP servers that stay blocked (asset_policy.mcp.denied): {', '.join(blocked)}")
        _note_unscannable_mcp(ctx, config_path, set(blocked))
    # GAP-0163: a legacy overlay that disagrees with llm_providers stays a live input.
    _report_providers_fold(ctx, result, refusal_only=True)


def migrated_rule_lines(record: dict) -> list[tuple[str, str]]:
    """One ``(kind, line)`` per rule of the operator's the custom-pack rebase
    changed, from migration-v9.json; the Go ``config.MigratedRuleLines`` prints
    the same lines in ``config migrate``. ``kind`` is ``expressed`` (still
    blocks, as on 0.8.x, a tool call whose text holds its literal, GAP-1478) or
    ``detection-only`` (GAP-1469). A built-in rule the operator gave a pattern of their own
    is kept under an ID of theirs and named by both IDs (GAP-1314)."""

    def strings(key: str) -> list[str]:
        return [item for item in record.get(key) or [] if isinstance(item, str) and item.isprintable()]

    was = {}
    for renamed in strings("renamed_rules"):
        old, sep, own = renamed.partition(" -> ")
        if sep:
            was[own] = old

    def name(rule: str) -> str:
        old = was.get(rule)
        return f"{rule} (your edited {old}; {old} is the shipped 1.0 rule)" if old else rule

    lines = []
    for rule in strings("expressed_rules"):
        lines.append((
            "expressed",
            f"{name(rule)}: enforced as on 0.8.x (its severity decides block or alert) when the text of a tool "
            "call holds its literal (as a whole word when the pattern has \\b): a command word, a quoted string, "
            "a file path, a network host or text a tool writes, such as file content",
        ))
    for rule in strings("detection_only_rules"):
        lines.append((
            "detection-only",
            f"{name(rule)}: detection-only for tool calls in 1.0 (its pattern is not a literal); "
            "add an expression to block",
        ))
    return lines


def _note_unscannable_mcp(ctx: MigrationContext, config_path: str, blocked: set[str]) -> None:
    """Name the MCP servers the 1.0 scanner refuses to start (GAP-1340).

    0.8.x ran a command path such as /usr/bin/true; 1.0 scans only npx or uvx
    with a package, or a URL. Such a server keeps running (its baseline is
    recorded without admission, GAP-1227) but is never scanned, so the summary,
    migration-v9.json (``unscannable_mcp``) and doctor name it with the fix.
    """
    try:
        from defenseclaw import config as config_mod
        from defenseclaw.scanner.mcp import unscannable_mcp_servers

        rows = [
            row for row in unscannable_mcp_servers(config_mod.load(data_dir=ctx.data_dir))
            if row["name"] not in blocked
        ]
    except Exception as exc:  # noqa: BLE001 - the notice is advisory; the migration already committed
        ux.warn(f"could not list the MCP servers a scan refuses to start: {exc}", indent="    ")
        return
    if not rows:
        return
    record_path = os.path.join(os.path.dirname(config_path), "migration-v9.json")
    try:
        with open(record_path, encoding="utf-8") as f:
            record = json.load(f)
        if isinstance(record, dict):
            record["unscannable_mcp"] = rows
            from defenseclaw.file_permissions import atomic_write_private_bytes

            atomic_write_private_bytes(record_path, (json.dumps(record, indent=2) + "\n").encode("utf-8"))
    except FileNotFoundError:
        pass
    except (OSError, ValueError) as exc:
        ux.warn(f"could not add the MCP servers a scan refuses to start to {record_path}: {exc}", indent="    ")
    ctx.changes.append(
        f"MCP servers that can no longer be scanned ({len(rows)}): the scanner starts only npx or uvx "
        "with a package, or a URL"
    )
    for row in rows:
        ctx.changes.append(
            f"  {row['name']} ({row['connector']}): command {row['command']!r} {row['runtime_effect']}; "
            f"fix: {row['fix']}"
        )


CONFIG_MIGRATIONS: dict[int, Callable[[MigrationContext], None]] = {8: _migrate_config_v9}
_V9_STEP_NAME = "config_version 8 → 9"
_PROVIDERS_FOLD_STEP_NAME = "fold the legacy custom-providers.json into config.yaml"


def _legacy_providers_overlay_pending(config_path: str, data_dir: str) -> bool:
    """Whether a config_version 9 home still has a legacy (operator-written)
    custom-providers.json for ``config migrate`` to fold into config.yaml
    (GAP-0163). A managed host keeps its admin's providers, and a file that
    sets request_overrides stays a live input, so neither is pending."""
    text = _read_config_text(config_path) if os.path.isfile(config_path) else None
    if text is None or _guardrail_runtime_migration_is_managed(text):
        return False
    try:
        raw = yaml.safe_load(text)
    except yaml.YAMLError:
        return False
    configured = str(raw.get("data_dir") or "").strip() if isinstance(raw, dict) else ""
    path = os.path.join(os.path.expanduser(configured) if configured else data_dir, "custom-providers.json")
    try:
        with open(path, encoding="utf-8") as f:
            overlay = json.load(f)
    except (OSError, ValueError):
        return False
    if not isinstance(overlay, dict) or overlay.get("_derived_from"):
        return False
    providers = overlay.get("providers")
    providers = providers if isinstance(providers, list) else []
    if any(isinstance(p, dict) and p.get("request_overrides") for p in providers):
        return False
    return bool(providers or overlay.get("ollama_ports"))


def _fold_legacy_providers_overlay(ctx: MigrationContext) -> None:
    """Fold a legacy custom-providers.json into llm_providers of a config
    that is already on its target config_version (GAP-0163). The one
    implementation is Go (``defenseclaw-gateway config migrate``, which folds
    before it moves anything): the lists are unioned, config.yaml keeps its
    values, and a field both set to different values folds nothing. That
    refusal is a warning, not a failure: config.yaml and the file stay as
    they are and the gateway keeps merging the file. A config_version 9 file
    is folded with ``--to 9`` so it stays on 9; ``--to 9`` would move a
    config_version 10 file back, so that one is folded with ``--to 10``."""
    from defenseclaw.config import CONFIG_VERSION_V9, source_config_version
    from defenseclaw.config_inspect import ConfigInspectError, migrate_config_v9, migrate_config_v10

    config_path = os.path.abspath(os.path.expanduser(ctx.active_config_path()))
    fold = migrate_config_v9 if (source_config_version(path=config_path) or 0) <= CONFIG_VERSION_V9 else migrate_config_v10
    try:
        result = fold(config_path=config_path)
    except ConfigInspectError as exc:
        raise MigrationError(f"folding the legacy custom-providers.json into config.yaml failed: {exc}") from exc
    _report_providers_fold(ctx, result)


def _report_providers_fold(ctx: MigrationContext, result: dict, *, refusal_only: bool = False) -> None:
    """Report what ``config migrate`` did with a legacy custom-providers.json."""
    fold = result.get("providers_fold")
    if not isinstance(fold, dict):
        return
    refused = fold.get("refused")
    if isinstance(refused, str) and refused and refused.isprintable():
        ux.warn(refused, indent="    ")
        return
    overlay, retired = str(fold.get("overlay") or ""), str(fold.get("retired") or "")
    # GAP-0184: headers a same-name merge dropped while the file was an input
    # are sent once it is folded; name them (never their values).
    sent = _provider_field_names(fold.get("headers_after_fold"))
    if sent:
        when = "the gateway now also sends" if retired else f"once {overlay} is removed, the gateway also sends"
        ctx.changes.append(
            f"{when} {sent} (before 1.0.3 a provider entry named like a built-in provider or an earlier entry "
            "lost its extra_headers); remove any you do not want from llm_providers.custom"
        )
    if refusal_only:
        return
    folded = [name for name in fold.get("folded") or [] if isinstance(name, str) and name.isprintable()]
    if folded:
        line = f"moved provider(s) {', '.join(folded)} from {overlay} into config.yaml llm_providers.custom"
        ctx.changes.append(line + (f"; the file is kept as {retired}" if retired else ""))
    elif retired:
        ctx.changes.append(f"{overlay} held nothing config.yaml lacked; it is kept as {retired}")


def _provider_field_names(entries: object) -> str:
    """``provider (field, ...); ...`` for a list of ``{"provider", "fields"}``
    entries (names only, never values)."""
    parts = []
    for entry in entries if isinstance(entries, list) else []:
        if not isinstance(entry, dict):
            continue
        provider = entry.get("provider")
        fields = [f for f in entry.get("fields") or [] if isinstance(f, str) and f.isprintable()]
        if isinstance(provider, str) and provider.isprintable() and fields:
            parts.append(f"{provider} ({', '.join(fields)})")
    return "; ".join(parts)


def _preview_config_v9(config_path: str, gateway_binary: str) -> None:
    """Dry-run the 8 -> 9 migration with the staged gateway (upgrade check).

    A config the new release can not migrate fails the check before the
    installer swaps anything; otherwise the operator sees what will move.
    """
    from defenseclaw.config_inspect import ConfigInspectError, migrate_config_v9

    try:
        preview = migrate_config_v9(config_path=config_path, dry_run=True, gateway_binary=gateway_binary)
    except ConfigInspectError as exc:
        raise MigrationError(f"the config_version 9 migration check failed: {exc}") from exc
    record = preview.get("record") or {}
    ux.echo(
        f"  {ux.dim('→')} config_version 9: {len(record.get('moved') or [])} policy values move into "
        f"config.yaml, {len(record.get('conflicts') or [])} conflicts"
    )

def _check_staged_gateway_accepts(config_path: str, data_dir: str, gateway_binary: str) -> None:
    """Fail the upgrade check when the staged gateway would refuse this config.

    The staged gateway loads the config the way it will at start, rule packs and
    their ``custom_packs`` pins included, so a pin it refuses ends the check
    before the installer stops the gateway or swaps anything (GAP-0158). The
    dry-run migration above validates the document only, not the packs it names.
    """
    from defenseclaw.config_inspect import ConfigInspectError, inspect_v8_config
    from defenseclaw.config_writer import plain_error

    try:
        inspect_v8_config("validate", config_path=config_path, data_dir=data_dir, gateway_binary=gateway_binary)
    except ConfigInspectError as exc:
        raise MigrationError(f"the new release would refuse your configuration: {plain_error(exc)}") from exc


# The schema written by the 0.8.5 hard cut. Anything older is a 0.x install
# that the frozen ``MIGRATIONS`` chain imports.
_FIRST_V8_CONFIG_VERSION = 8
# The 0.x chain step that converts a config to v8.
_V8_IMPORT_VERSION = "0.8.5"
_LEGACY_STATE_FILE = ".migration_state.json"
_CONFIG_VERSION_LINE = re.compile(r"^config_version[ \t]*:[^\r\n]*", re.MULTILINE)


class MigrationError(RuntimeError):
    """The data directory could not be brought to the current schema."""


class ConfigTooNewError(MigrationError):
    """config.yaml was written by a newer DefenseClaw than this one."""


@dataclass
class MigrateResult:
    """What ``migrate`` found and did."""

    from_config_version: int | None
    to_config_version: int
    applied: list[str] = field(default_factory=list)
    changed: bool = False


def migrate(
    data_dir: str,
    *,
    openclaw_home: str | None = None,
    from_version: str | None = None,
    check: bool = False,
    gateway_binary: str | None = None,
) -> MigrateResult:
    """Bring ``data_dir`` to the config schema this build reads.

    ``from_version`` is the DefenseClaw version that wrote the data. It only
    matters for installs older than 0.8.5, whose chain position the config
    alone cannot tell, and only when the install has no 0.x migration cursor:
    the cursor records which steps actually ran (a step that failed on an
    earlier upgrade is retried), so it wins over a version number.

    ``check`` changes nothing: it reports the pending steps and raises
    :class:`ConfigTooNewError` for a config from a newer release, and
    :class:`MigrationError` when every configured connector is one this
    release does not ship (the upgrade would leave a gateway that cannot
    start). For a 0.x
    install with ``gateway_binary`` set, it also converts a scratch copy with
    that (staged) gateway so a conversion failure surfaces before the
    installer swaps anything.
    """

    from defenseclaw import __version__
    from defenseclaw.config import (
        CURRENT_CONFIG_VERSION,
        NEW_CONFIG_VERSION,
        ConfigVersionError,
        config_damage_message,
        new_config_version,
        source_config_version,
    )

    data_dir = os.path.abspath(os.path.expanduser(data_dir))
    ctx = MigrationContext(
        openclaw_home="",
        data_dir=data_dir,
        from_version=from_version or "",
        to_version=__version__,
    )
    config_path = ctx.active_config_path()
    try:
        version = source_config_version(path=config_path)
    except ConfigVersionError as exc:
        raise MigrationError(str(exc)) from exc
    if version is None:
        return MigrateResult(None, new_config_version())
    if version == 0 and (damage := config_damage_message(config_path)):
        # An empty file is not a 0.x install to import (GAP-1633).
        raise MigrationError(damage)
    if version > CURRENT_CONFIG_VERSION:
        raise ConfigTooNewError(
            f"{config_path} has config_version {version}, but DefenseClaw {__version__} "
            f"reads up to {CURRENT_CONFIG_VERSION}. It was written by a newer DefenseClaw; "
            "install that version again or run 'defenseclaw rollback'."
        )
    ctx.openclaw_home = os.path.expanduser(openclaw_home or _configured_openclaw_home(config_path))

    if version <= _FIRST_V8_CONFIG_VERSION and _secure_client_stays_on_v8(config_path):
        target = _FIRST_V8_CONFIG_VERSION
    elif version <= NEW_CONFIG_VERSION:
        # An upgrade writes what a new config.yaml gets (config.NEW_CONFIG_VERSION).
        target = new_config_version()
    else:
        target = CURRENT_CONFIG_VERSION
    steps = _pending_migration_steps(version, from_version, data_dir, config_path, target)
    names = [name for name, _step in steps]
    if check:
        _check_connector_roster(
            config_path, data_dir, __version__, gateway_binary=gateway_binary, from_version=from_version or ""
        )
        _check_opencode_v2(data_dir, __version__)
        # The v8 conversion reads the config as it is now, so the preflight is
        # only meaningful when no earlier 0.x step would change it first; the
        # real migration still validates and the installer rolls back on failure.
        v8_first = bool(names) and names[0].startswith(f"0.x import {_V8_IMPORT_VERSION}:")
        if version < _FIRST_V8_CONFIG_VERSION and gateway_binary and v8_first:
            try:
                with tempfile.TemporaryDirectory(prefix=".migrate-check-", dir=data_dir) as scratch:
                    _preflight_observability_v8(ctx, scratch, gateway_binary=gateway_binary)
            except MigrationError:
                raise
            except Exception as exc:  # noqa: BLE001 - reported like a failed step
                raise MigrationError(f"the v8 conversion check failed: {exc}") from exc
        if version >= _FIRST_V8_CONFIG_VERSION and gateway_binary:
            if _V9_STEP_NAME in names:
                # The staged migration validates the resulting document and
                # its assets. The original v8 document may still contain keys
                # that the migration removes, such as update_check.
                _preview_config_v9(config_path, gateway_binary)
            else:
                _check_staged_gateway_accepts(config_path, data_dir, gateway_binary)
        return MigrateResult(version, target, names)

    if steps:
        _tighten_group_writable(ctx, [config_path, os.path.join(data_dir, ".env")])
    for name, step in steps:
        ux.echo(f"  {ux.dim('→')} {display_step_name(name)}")
        try:
            step(ctx)
        except Exception as exc:  # noqa: BLE001 - surfaced to the installer, which rolls back
            raise MigrationError(f"{name} failed: {exc}") from exc
    for change in ctx.changes:
        ux.ok(change, indent="    ")
    _report_legacy_cursor_open(config_path, from_version or "")
    try:
        reached = source_config_version(path=config_path)
    except ConfigVersionError as exc:
        raise MigrationError(str(exc)) from exc
    if reached != target:
        raise MigrationError(f"{config_path} is at config_version {reached} after migrating; expected {target}")
    _restore_set_aside_keys(data_dir, config_path)
    _refresh_local_observability_bundle(data_dir, __version__)
    _record_legacy_local_splunk_sink(data_dir, config_path)
    _refresh_guardrail_profiles(data_dir, config_path)
    _refresh_rego_policies(data_dir, config_path)
    # An agent that updated itself since setup is selected again (GAP-2513);
    # a 0.x import has no sealed agent, so this does nothing there.
    reselect_updated_windows_agents(data_dir)
    # A 0.8.x release may already have written config_version 8 (GAP-1390), so
    # the writer's version decides too: no 0.x release recorded the agents.
    if version < _FIRST_V8_CONFIG_VERSION or _version_before(from_version or "", (1, 0, 0)):
        _select_windows_agents(data_dir)
    # Every upgrade: 1.0.2-1.0.4 also wrote some hook credentials with an
    # inherited DACL (GAP-2207), not only 0.x. Sealing is idempotent.
    _seal_windows_hook_credentials(data_dir)
    return MigrateResult(version, target, names, changed=bool(names))


def _record_legacy_local_splunk_sink(data_dir: str, config_path: str) -> None:
    """Record the local Splunk sink 1.0.3 or earlier local setup created (GAP-2128).

    Without the record the sink counts as remote and its exporter sends the
    HEC token to any account that listens on 127.0.0.1:8088 once the stack is
    stopped. Only a sink its bridge contract and Docker container prove is
    recorded. Best effort: a failure names the setup rerun that records it,
    and the upgrade goes on.
    """
    if not os.path.isdir(os.path.join(data_dir, "splunk-bridge")):
        return
    gateway_token_env = ""
    try:
        root = yaml.safe_load(_read_config_text(config_path) or "") or {}
        gateway = root.get("gateway") if isinstance(root, dict) else None
        if isinstance(gateway, dict) and isinstance(gateway.get("token_env"), str):
            gateway_token_env = gateway["token_env"]
    except yaml.YAMLError:
        pass
    try:
        from defenseclaw.commands.cmd_setup import record_legacy_local_splunk_sink

        recorded = record_legacy_local_splunk_sink(data_dir, gateway_token_env=gateway_token_env)
    except Exception as exc:  # noqa: BLE001 - best effort, named with its remedy
        ux.warn(
            f"The local Splunk sink could not be recorded ({type(exc).__name__}); until it is, its "
            "token may go to another account's listener on its address. Run: defenseclaw setup splunk --logs"
        )
        return
    if recorded:
        ux.ok(f"Recorded the local Splunk sink {recorded} that an earlier local setup created", indent="    ")


def _restore_set_aside_keys(data_dir: str, config_path: str) -> None:
    """Put back the config keys a downgrade set aside (GAP-0137).

    ``defenseclaw upgrade --version`` to a release older than a key takes the
    key out of config.yaml (the older installer refuses it) and keeps it in
    ``upgrade_shim.SET_ASIDE_FILE``. This release puts back the keys it has,
    unless config.yaml sets one again; keys of a later release stay in the
    file for that release. Best effort: a key that cannot be put back is
    named with the command that sets it, and the upgrade goes on.
    """

    from defenseclaw.config_writer import ACTOR_MIGRATION, Change, apply, plain_error
    from defenseclaw.upgrade_shim import (
        IN_PROCESS_CLASSIFIERS,
        RUNTIME_ENABLED_KEY,
        RUNTIME_PLANES_KEY,
        SET_ASIDE_FILE,
        config_value,
        is_plane_d,
        newer_config_key,
        planes_without_d,
    )

    path = os.path.join(data_dir, SET_ASIDE_FILE)
    try:
        with open(path, encoding="utf-8") as stream:
            record = json.load(stream)
    except FileNotFoundError:
        return
    except (OSError, ValueError) as exc:
        ux.warn(f"Could not read {path} ({exc}); set the keys it lists again with 'defenseclaw config set'")
        return
    keys = record.get("keys") if isinstance(record, dict) else None
    if not isinstance(keys, dict):
        ux.warn(f"{path} lists no keys; remove it")
        return
    items = record.get("items")
    items = items if isinstance(items, dict) else {}
    from defenseclaw import sandbox_keys
    config_body: bytes | None = None
    held_planes = keys.get(RUNTIME_PLANES_KEY)
    if isinstance(held_planes, list) and any(is_plane_d(plane) for plane in held_planes):
        try:
            with open(config_path, "rb") as stream:
                config_body = stream.read()
        except OSError:
            pass
    current = sandbox_keys.checked_safe_load(
        config_body.decode("utf-8") if config_body is not None else _read_config_text(config_path) or ""
    ) or {}
    put: dict[str, object] = {}
    moved: dict[str, object] = {}
    spelled: dict[str, str] = {}  # held name -> the name in this file
    for key, value in keys.items():
        entry = newer_config_key(key)
        held = key
        if sandbox_keys.document_config_version(current) >= sandbox_keys.CONFIG_VERSION_V10:
            # Set aside from a config_version 9 file (openshell.*); this file
            # holds it under sandbox: (config_version 10).
            key = sandbox_keys.sandbox_key_v10(key)[0] or key
        spelled[held] = key
        if entry is None or config_value(current, key) not in (None, ""):
            continue
        if entry[0] != held and not _set_aside_owner_is_there(current, key, items):
            # A key inside a list item or a map value (rel-1-0-10:GAP-0644) goes back only onto
            # the item it came from: same place and identity. Never onto another model.
            moved[key] = value
            continue
        put[key] = value
    runtime_keys: dict[str, object] = {}
    runtime_already_restored = False
    if config_body is not None:
        older_planes = planes_without_d(held_planes)
        current_planes = config_value(current, RUNTIME_PLANES_KEY)
        current_enabled = config_value(current, RUNTIME_ENABLED_KEY)
        restore_enabled = not older_planes and keys.get(RUNTIME_ENABLED_KEY) is True
        runtime_already_restored = current_planes == held_planes and (not restore_enabled or current_enabled is True)
        unchanged = (
            current_planes == older_planes
            if older_planes
            else current_planes in (None, []) and current_enabled in (None, False)
        )
        if unchanged:
            runtime_keys[RUNTIME_PLANES_KEY] = held_planes
            if restore_enabled:
                runtime_keys[RUNTIME_ENABLED_KEY] = True
            put.update(runtime_keys)
        elif not runtime_already_restored:
            ux.warn(
                "AI Discovery runtime settings changed since the downgrade. "
                f"The original Plane D selection is kept in {path}."
            )
    # rel-1-0-10:GAP-0767: decisions set aside whole go back to their place, unless one with
    # the same name was added on the older release.
    held_decisions = record.get("decisions") if isinstance(record.get("decisions"), list) else []
    decisions = config_value(current, "routing.decisions")
    decisions = list(decisions) if isinstance(decisions, list) else []
    taken = {d.get("name") for d in decisions if isinstance(d, dict)}
    returned: list[dict] = []
    kept_decisions: list[dict] = []
    for held in sorted((d for d in held_decisions if isinstance(d, dict)), key=lambda d: int(d.get("index") or 0)):
        value = held.get("value")
        name = value.get("name") if isinstance(value, dict) else None
        if not isinstance(name, str):
            continue
        if name in taken:
            # Kept in the record (below): the older release added a decision with this name.
            kept_decisions.append(held)
            ux.warn(
                f"Did not put back the routing decision {name}: config.yaml has one with that name again. "
                f"It is kept in {path}: {json.dumps(value, sort_keys=True)}"
            )
            continue
        decisions.insert(min(int(held.get("index") or 0), len(decisions)), value)
        taken.add(name)
        returned.append(held)
    # Substrate profile assignments set aside whole (upgrade_shim.NEWER_ITEM_KEYS) go back to
    # their places in their original order: the lowest index first, each where it was.
    held_assignments = record.get("assignments") if isinstance(record.get("assignments"), list) else []
    assignments = config_value(current, "guardrail.profile_assignments")
    assignments = list(assignments) if isinstance(assignments, list) else []
    returned_assignments: list[dict] = []
    kept_assignments: list[dict] = []
    for held in sorted(
        (a for a in held_assignments if isinstance(a, dict) and isinstance(a.get("value"), dict)),
        key=lambda a: int(a.get("index") or 0),
    ):
        if held["value"] not in assignments:
            assignments.insert(min(int(held.get("index") or 0), len(assignments)), held["value"])
        returned_assignments.append(held)
    # rel-1-0-10:GAP-0769: routing the downgrade switched off for the older release (it could not
    # run the in-process classifier) is switched back on with that classifier.
    switched = record.get("switched") if isinstance(record.get("switched"), dict) else {}
    classifier = put.get("routing.classifier", config_value(current, "routing.classifier"))
    for key, value in switched.items():
        if key == "routing.enabled" and classifier in IN_PROCESS_CLASSIFIERS and config_value(current, key) in (None, False):
            put[key] = value
            ux.ok(f"Routing is on again with the {classifier} classifier, as before the downgrade", indent="    ")
    if moved:
        # Kept in the record (below), named by the item they belonged to, never by an index that moved.
        for key, value in moved.items():
            owner = next((name for item, name in items.items() if key.startswith(item + ".")), "")
            if isinstance(owner, dict):
                where = f"the price row for {owner.get('provider')}/{owner.get('model')}"
            elif owner and key.startswith("routing.admin.budgets["):
                where = f"the routing budget {owner}"
            else:
                where = f"the routing model named {owner}" if owner else "its block"
            setting = key.rsplit(".", 1)[-1]
            ux.warn(
                f"Did not put back {setting} of {where} (set aside by the downgrade as {key}): it is gone or "
                f"moved since then. Its value is kept in {path}: {json.dumps(value, sort_keys=True)}; add it "
                f"to {where} in config.yaml, then remove that entry from {path}"
            )
    refused: dict[str, object] = {}  # rel-1-0-10:GAP-1145: kept in the record, set by hand
    if put:
        why = f"put back after the downgrade to {record.get('for') or 'an older release'}"

        def put_back(group: dict[str, object]) -> Exception | None:
            try:
                apply(
                    [Change(key, value) for key, value in group.items()],
                    ACTOR_MIGRATION,
                    why,
                    expect_sha256=(
                        hashlib.sha256(config_body).hexdigest() if RUNTIME_PLANES_KEY in group else None
                    ),
                    path=config_path,
                )
            except Exception as exc:  # noqa: BLE001 - a refused value is named, the upgrade goes on
                return exc
            return None

        # One try keeps the keys together, as one edit. A refused value must not hold back the
        # others: then the routing.* keys (an alias, a classifier, a threshold refer to each
        # other) and runtime keys are retried in groups, and every other key alone.
        failures: list[tuple[dict[str, object], Exception]] = []
        failure = put_back(put)
        if failure is None:
            ux.ok(f"Put back {', '.join(put)}, set aside by the downgrade", indent="    ")
        else:
            routing_keys = {key: value for key, value in put.items() if key.startswith("routing.")}
            groups = [runtime_keys] if runtime_keys else []
            groups += [{key: value} for key, value in put.items() if key not in routing_keys and key not in runtime_keys]
            if routing_keys:
                groups.append(routing_keys)
            if len(groups) == 1:
                failures.append((put, failure))
            else:
                for group in groups:
                    group_failure = put_back(group)
                    if group_failure is None:
                        ux.ok(f"Put back {', '.join(group)}, set aside by the downgrade", indent="    ")
                    else:
                        failures.append((group, group_failure))
        for group, group_failure in failures:
            refused.update(group)
            commands = "; ".join(f"defenseclaw config set {key} {value}" for key, value in group.items())
            ux.warn(f"Could not put back {', '.join(group)} ({plain_error(group_failure)}); set it again with: {commands}")
    if returned:
        # Apart from the keys: a decision the older release's edits no longer fit (a model or
        # signal it names is gone) is refused alone and kept, and never holds the rest back.
        try:
            apply(
                [Change("routing.decisions", decisions)],
                ACTOR_MIGRATION,
                f"put back routing decisions after the downgrade to {record.get('for') or 'an older release'}",
                path=config_path,
            )
            ux.ok(
                f"Put back the routing decisions {', '.join(str(d['value'].get('name')) for d in returned)}",
                indent="    ",
            )
        except Exception as exc:  # noqa: BLE001 - kept in the record, named with its value
            kept_decisions += returned
            for held in returned:
                ux.warn(
                    f"Could not put back the routing decision {held['value'].get('name')} ({plain_error(exc)}). "
                    f"It is kept in {path}: {json.dumps(held['value'], sort_keys=True)}"
                )
    if returned_assignments:
        # Apart from the rest, as the decisions: an assignment whose profile is gone is refused
        # alone and kept in the record with its value.
        try:
            apply(
                [Change("guardrail.profile_assignments", assignments)],
                ACTOR_MIGRATION,
                f"put back Substrate profile assignments after the downgrade to {record.get('for') or 'an older release'}",
                path=config_path,
            )
            ux.ok(
                "Put back the Substrate profile assignments of "
                + ", ".join(str(a.get("profile")) for a in returned_assignments),
                indent="    ",
            )
        except Exception as exc:  # noqa: BLE001 - kept in the record, named with its value
            kept_assignments += returned_assignments
            for held in returned_assignments:
                ux.warn(
                    f"Could not put back the Substrate profile assignment of {held.get('profile')} "
                    f"({plain_error(exc)}). It is kept in {path}: {json.dumps(held['value'], sort_keys=True)}"
                )
    later = {
        key: value
        for key, value in keys.items()
        if newer_config_key(key) is None or spelled.get(key, key) in moved or spelled.get(key, key) in refused
    }
    if runtime_already_restored or (runtime_keys and RUNTIME_PLANES_KEY not in refused):
        later.pop(RUNTIME_PLANES_KEY, None)
        later.pop(RUNTIME_ENABLED_KEY, None)
    try:
        if later or kept_decisions or kept_assignments:
            from defenseclaw.upgrade_shim import _write_private_json

            kept = {
                key: value for key, value in record.items() if key not in ("items", "decisions", "assignments", "switched")
            }
            kept["keys"] = later
            if "routing.enabled" in refused and isinstance(switched, dict) and "routing.enabled" in switched:
                kept["switched"] = {"routing.enabled": switched["routing.enabled"]}
            later_items = {item: name for item, name in items.items() if any(k.startswith(item + ".") for k in later)}
            if later_items:
                kept["items"] = later_items
            if kept_decisions:
                kept["decisions"] = kept_decisions
            if kept_assignments:
                kept["assignments"] = kept_assignments
            _write_private_json(path, kept)
        else:
            os.remove(path)
    except OSError as exc:
        ux.warn(f"Could not update {path} ({exc})")


def _set_aside_owner_is_there(current: object, key: str, items: dict) -> bool:
    """Check that a held key still has a mapping parent and the original list-item identity."""

    from defenseclaw.upgrade_shim import config_value, list_item_identity

    parent = key.rsplit(".", 1)[0]
    if not isinstance(config_value(current, parent), dict):
        return False
    return all(
        list_item_identity(item, config_value(current, item)) == identity
        for item, identity in items.items()
        if key.startswith(item + ".")
    )


def _seal_windows_hook_credentials(data_dir: str) -> None:
    """Give the hook credentials an older Windows install wrote a private DACL.

    0.8.x, and 1.0.2-1.0.4 for some connectors (GAP-2207), left
    ``hooks\\.hook-<scope>.token`` and ``.otlp-<scope>.token``
    with the DACL they inherit from the folder. Later releases keep those files, and
    ``defenseclaw setup rotate-token`` refuses a hook credential whose DACL is
    inheritable (GAP-0364). A file that only trusted principals can read gets
    the owner-only DACL 1.x writes; any other is left as it is: the gateway
    re-issues a token another account could read.
    """

    if os.name != "nt":
        return
    from defenseclaw.file_permissions import protect_private_file, windows_acl_custody_confidentiality_error

    hooks = os.path.join(data_dir, "hooks")
    try:
        names = sorted(os.listdir(hooks))
    except OSError:
        return
    for name in names:
        folded = name.casefold()
        if not folded.endswith(".token") or not folded.startswith((".hook-", ".otlp-")):
            continue
        path = os.path.join(hooks, name)
        try:
            if (
                windows_acl_custody_confidentiality_error(path) != "Windows DACL is inheritable"
                or windows_acl_custody_confidentiality_error(path, allow_inheritable=True) is not None
            ):
                continue
            protect_private_file(path)
        except OSError as exc:
            ux.warn(f"Could not make {path} private ({exc}); 'defenseclaw setup rotate-token' refuses it until it is private")


def _refresh_guardrail_profiles(data_dir: str, config_path: str) -> None:
    """Bring unedited seeded guardrail profiles to this release's rules.

    Best effort: a failure keeps the previous profile, which still loads.
    """

    from defenseclaw.guardrail_profiles import refresh_stock_profiles

    text = _read_config_text(config_path) or ""
    policy_dir = _configured_policy_dir(data_dir, text)
    guardrail_dir = os.path.join(policy_dir, "guardrail")
    copies = _rebased_profile_copies(config_path, guardrail_dir)
    result = refresh_stock_profiles(
        policy_dir,
        os.path.join(data_dir, "backups"),
        # A managed host's administrator owns policy_dir, and so does whoever owns a folder outside the data home:
        # nothing is put back there (as for Rego).
        seed_missing=not _guardrail_runtime_migration_is_managed(text) and _path_within(guardrail_dir, data_dir),
        # GAP-1480: an edited pack the 1.0 migration made a copy of stays as the 0.8.x rollback needs it.
        frozen=frozenset(copies),
    )
    if result.refreshed:
        ux.ok(
            f"Updated guardrail rule packs {', '.join(result.refreshed)} to this release "
            f"(previous copies in {result.backup_dir})",
            indent="    ",
        )
    if result.seeded:
        ux.ok(
            f"Put back the guardrail rule packs {', '.join(result.seeded)} that were missing from {guardrail_dir}",
            indent="    ",
        )
    for name in result.kept_modified:
        if name in copies:
            # GAP-1480: the config_version 9 migration made the edited folder
            # a 1.0 copy, which the config selects instead of the preset.
            pack, path = copies[name]
            ux.warn(
                f"kept your edited guardrail rule pack {name} in {guardrail_dir} as it is for a rollback to 0.8.x; "
                f"the config selects its 1.0 copy {path} (guardrail.custom_packs.{pack}), which carries your "
                "edits over to this release's rules (the lines above name the rules of yours it changed). As a "
                "custom pack it does not get the rule changes of later releases",
                indent="    ",
            )
        elif name in result.kept_whole:
            ux.warn(
                f"kept guardrail rule pack {name} in {guardrail_dir} as it is: bringing its unedited files to this "
                f"release's would make the pack refused ({result.kept_whole[name]}). Fix that, then run "
                "'defenseclaw migrate' to bring the pack to this release's rules",
                indent="    ",
            )
        elif files := result.kept_files.get(name):
            # GAP-2342: the other files of the pack were brought to this release; only these stay as they are.
            ux.warn(
                f"kept your edited {', '.join(files)} in guardrail rule pack {name} ({guardrail_dir}); "
                "a kept file does not get this release's rule changes. To use this release's copy, "
                "move the file out of the pack folder and run 'defenseclaw migrate'",
                indent="    ",
            )
    for error in result.errors:
        ux.warn(f"guardrail rule pack was not updated ({error})", indent="    ")


def _rebased_profile_copies(config_path: str, guardrail_dir: str) -> dict[str, tuple[str, str]]:
    """The 1.0 copies of edited seeded rule packs the config pins (GAP-1480).

    The config_version 9 migration writes ``<guardrail_dir>/<name>-1.0`` (or
    ``-1.0-N``) and pins it as a custom pack. Returns ``{name: (custom pack,
    path)}``.
    """

    try:
        raw = yaml.safe_load(_read_config_text(config_path) or "") or {}
    except yaml.YAMLError:
        return {}
    guardrail = raw.get("guardrail") if isinstance(raw, dict) else None
    packs = guardrail.get("custom_packs") if isinstance(guardrail, dict) else None
    if not isinstance(packs, dict):
        return {}
    root = os.path.normcase(os.path.normpath(guardrail_dir))
    copies: dict[str, tuple[str, str]] = {}
    for pack, entry in packs.items():
        path = entry.get("path") if isinstance(entry, dict) else None
        if not isinstance(path, str):
            continue
        path = os.path.normpath(os.path.expanduser(path))
        if os.path.normcase(os.path.dirname(path)) != root:
            continue
        name, marker, suffix = os.path.basename(path).partition("-1.0")
        if marker and name in ("default", "strict", "permissive") and (
            not suffix or (suffix[0] == "-" and suffix[1:].isdigit())
        ):
            copies.setdefault(name, (str(pack), path))
    return copies


def _configured_policy_dir(data_dir: str, config_text: str) -> str:
    """The config's policy_dir, else <data_dir>/policies."""

    try:
        raw = yaml.safe_load(config_text) or {}
    except yaml.YAMLError:
        raw = {}
    configured = raw.get("policy_dir") if isinstance(raw, dict) else None
    if isinstance(configured, str) and configured.strip():
        return os.path.expanduser(configured.strip())
    return os.path.join(data_dir, "policies")


def _refresh_rego_policies(data_dir: str, config_path: str) -> None:
    """Bring the shipped Rego modules in policy_dir to this release (GAP-0776).

    init only wrote missing modules, so an upgraded install kept enforcing
    the modules of the release that first seeded it. Best effort, like the
    rule packs: a module that fails to update keeps the previous one, which
    still loads. A managed host is left alone: its administrator owns
    policy_dir, and Secure Client keeps its version 8 policy (issue #1092).
    So is a policy_dir outside the data home, which the upgrade's rollback
    copy does not cover (as the v9 migration does).
    """

    from defenseclaw.paths import bundled_rego_dir
    from defenseclaw.rego_policies import refresh_rego, stale_modules

    text = _read_config_text(config_path) or ""
    if _guardrail_runtime_migration_is_managed(text):
        return
    policy_dir = _configured_policy_dir(data_dir, text)
    if not _path_within(os.path.join(policy_dir, "rego"), data_dir):
        stale = stale_modules(policy_dir)
        if stale:
            ux.warn(
                f"did not update the Rego policies {', '.join(stale)} in {os.path.join(policy_dir, 'rego')}: "
                "a rollback restores only the data home, and that folder is outside it. "
                f"Copy this release's modules from {bundled_rego_dir()} to use its policy changes",
                indent="    ",
            )
        return
    result = refresh_rego(policy_dir, os.path.join(data_dir, "backups"))
    if result.refreshed:
        ux.ok(
            f"Updated the Rego policies {', '.join(result.refreshed)} to this release "
            f"(previous copies in {result.backup_dir})",
            indent="    ",
        )
    if result.replaced_edited:
        ux.warn(
            f"replaced the edited Rego policies {', '.join(result.replaced_edited)} in {result.dest} with this "
            f"release's; your copies are in {result.backup_dir}. Re-apply your changes, or keep your own rules "
            "in a file of another name, which upgrades do not touch",
            indent="    ",
        )
    if result.retired:
        ux.ok(
            f"Moved {', '.join(result.retired)}, which this release no longer ships, to {result.backup_dir}",
            indent="    ",
        )
    if result.kept:
        ux.warn(
            f"kept {', '.join(result.kept)} in {result.dest}: not a regular file, so it does not get this "
            "release's policy changes",
            indent="    ",
        )
    for error in result.errors:
        ux.warn(f"Rego policy was not updated ({error})", indent="    ")


def _path_within(path: str, root: str) -> bool:
    path, root = (os.path.normcase(os.path.realpath(os.path.expanduser(p))) for p in (path, root))
    try:
        return os.path.commonpath([path, root]) == root
    except ValueError:  # different drives on Windows
        return False


def _select_windows_agents(data_dir: str) -> None:
    """Record the agent executables a 0.x Windows install's connectors run.

    On Windows the gateway runs an agent such as codex.exe only from a
    setup-selected, hashed executable, which 0.x never recorded, so the first
    1.x gateway start would refuse the imported connectors. The selection is
    what ``defenseclaw setup`` records. An agent that is not installed is
    reported, not fatal: its connector then needs ``defenseclaw setup``.
    """

    if os.name != "nt":
        return
    from defenseclaw import config as config_module
    from defenseclaw.agent_selection import record_setup_agent_selections, setup_agent_selection_connectors

    try:
        connectors = setup_agent_selection_connectors(config_module.load(data_dir=data_dir).active_connectors())
        if not connectors:
            # Nothing to select, so no receipt: the installer starts the new
            # gateway only to seal one.
            return
        selections, errors = record_setup_agent_selections(data_dir, connectors)
        if errors and selections:
            # A failed probe records nothing; keep the agents that were found.
            selections, retry_errors = record_setup_agent_selections(data_dir, list(selections))
            if retry_errors:
                errors.update(retry_errors)
                selections = {}
    except Exception as exc:  # noqa: BLE001 - the gateway start reports what it needs
        ux.warn(f"could not record the agent executables for the imported connectors: {exc}", indent="    ")
        return
    for name, selection in sorted(selections.items()):
        ux.ok(f"selected {selection.executable} for the {name} connector", indent="    ")
    for name, detail in sorted(errors.items()):
        ux.warn(f"no {name} executable to select ({detail}); run 'defenseclaw setup {name}'", indent="    ")


def _sealed_windows_agent_changed(data_dir: str, connector: str) -> bool:
    """Whether the program setup sealed for *connector* is no longer the one on disk."""

    from defenseclaw.agent_selection import stable_executable_sha256

    try:
        with open(os.path.join(data_dir, "hook_contract_lock.json"), encoding="utf-8") as handle:
            entry = (json.load(handle).get("connectors") or {}).get(connector) or {}
    except (OSError, ValueError, AttributeError):
        return False
    executable = str(entry.get("agent_executable") or "")
    sealed = str(entry.get("agent_executable_sha256") or "").lower()
    if (
        entry.get("agent_executable_source") != "setup-selected"
        or not executable
        or not re.fullmatch(r"[0-9a-f]{64}", sealed)
    ):
        return False
    if not os.path.isfile(executable):
        return True
    try:
        return stable_executable_sha256(executable) != sealed
    except OSError:
        return False


def reselect_updated_windows_agents(data_dir: str) -> None:
    """Select again an agent program that updated itself since setup (GAP-2513).

    On Windows the gateway runs codex.exe (and the other protected agents)
    only while it is the file setup sealed in hook_contract_lock.json. Codex
    updates itself (its "Update now" prompt runs npm install -g), and the next
    upgrade then failed to start the gateway and put the old install back with
    its gateway stopped until ``defenseclaw setup codex`` ran. Running the
    installer is the same explicit action: the connectors whose sealed
    program changed get the selection setup records, with the same checks,
    and the gateway seals the new program. An unchanged connector keeps its
    sealed lock; managed installs are left to the administrator.
    """

    if os.name != "nt":
        return
    from defenseclaw import config as config_module
    from defenseclaw.agent_selection import record_setup_agent_selections, setup_agent_selection_connectors

    try:
        cfg = config_module.load(data_dir=data_dir)
        if config_module._is_managed_enterprise_mode(getattr(cfg, "deployment_mode", "")) or (
            config_module._is_managed_enterprise_mode(os.environ.get(config_module.DEPLOYMENT_MODE_ENV))
        ):
            return
        changed = [
            name
            for name in setup_agent_selection_connectors(cfg.active_connectors())
            if _sealed_windows_agent_changed(data_dir, name)
        ]
        if not changed:
            return
        selections, errors = record_setup_agent_selections(data_dir, changed)
        if errors and selections:
            selections, retry_errors = record_setup_agent_selections(data_dir, list(selections))
            if retry_errors:
                errors.update(retry_errors)
                selections = {}
    except Exception as exc:  # noqa: BLE001 - the gateway start reports what it needs
        ux.warn(f"could not check the agent programs setup selected: {exc}", indent="    ")
        return
    for name, selection in sorted(selections.items()):
        ux.warn(
            f"{name} changed since DefenseClaw set it up (an agent update does this); "
            f"selected {selection.executable} ({selection.raw_version}) for the {name} connector",
            indent="    ",
        )
    for name, detail in sorted(errors.items()):
        ux.warn(f"no {name} executable to select ({detail}); run 'defenseclaw setup {name}'", indent="    ")


def _tighten_group_writable(ctx: MigrationContext, paths: list[str]) -> None:
    """Make config files that group or others can write private (0600).

    0.x releases wrote them with the process umask, so on distributions whose
    default umask is 002 they are group-writable, which the v8 activation
    refuses. Only files this user owns are changed.
    """

    if os.name != "posix":
        return
    for path in paths:
        try:
            info = os.lstat(path)
        except OSError:
            continue
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or not info.st_mode & 0o022:
            continue
        try:
            os.chmod(path, 0o600)
        except OSError as exc:
            raise MigrationError(f"could not make {path} private: {exc}") from exc
        ctx.changes.append(f"made {os.path.basename(path)} private ({oct(stat.S_IMODE(info.st_mode))} → 0o600)")


_LEGACY_STEP_PREFIX = re.compile(r"^0\.x import [^:]+: ")


def display_step_name(name: str) -> str:
    """Return a migration step name in user terms.

    The "0.x import X.Y.Z: " prefix keys a step to the release that
    introduced it, which reads as the wrong version when a newer 0.x
    config is migrated (GAP-1500). Human output shows only the
    description; JSON keeps the full step names.
    """
    return _LEGACY_STEP_PREFIX.sub("", name)


def _secure_client_stays_on_v8(config_path: str) -> bool:
    """A Secure Client config stays on config_version 8 (issue #1092): the
    8 -> 9 step has nothing to do for it, as when 8 was the current version."""
    from defenseclaw.config_writer import secure_client_managed

    text = _read_config_text(config_path)
    return text is not None and secure_client_managed(text.encode("utf-8"))


# ---------------------------------------------------------------------------
# Upgrade step: the DefenseClaw master token is not the OpenClaw token (R-TOK)
# ---------------------------------------------------------------------------
#
# DefenseClaw 1.0.9 and earlier used the OpenClaw gateway.auth.token as its own
# API token: init and setup saved it as OPENCLAW_GATEWAY_TOKEN and set
# gateway.token_env to that name, and setup openclaw copied it under both
# gateway-token names. The OpenClaw account, its plugins and any tool that
# reads openclaw.json then held the token that can allow, unblock and stop the
# gateway. From 1.0.10 OPENCLAW_GATEWAY_TOKEN is only the credential the
# gateway presents to the OpenClaw WebSocket. Like the connector roster step
# this one has no config_version: it runs whenever an install still has that
# shape.

def _gateway_token_env_rewritten(text: str) -> str | None:
    """``text`` with ``gateway.token_env: OPENCLAW_GATEWAY_TOKEN`` repointed at
    ``DEFENSECLAW_GATEWAY_TOKEN``, or None when it has no such line.

    Only the ``token_env:`` line of the top-level ``gateway:`` block changes
    (found with the shared CRLF/EOF-aware block matcher): its indentation,
    quotes, inline comment and line ending stay as they are, and so does every
    other byte. The name compares case-insensitively on Windows.
    """
    block_match = _find_top_level_block(text, "gateway")
    if not block_match:
        return None

    body_start = block_match.start("body")
    body_end = block_match.end("body")
    body = block_match.group("body")

    pattern = re.compile(
        r"""
        (?P<prefix>^[ \t]+token_env\s*:\s*)   # indent + key + colon + space
        (?P<quote>["']?)                       # optional opening quote
        OPENCLAW_GATEWAY_TOKEN                 # the OpenClaw credential name
        (?P=quote)                             # matching closing quote
        (?P<suffix>[ \t]*(?:\#[^\n]*)?(?:\r?\n|$))  # trailing space + optional comment + EOL/EOF
        """,
        flags=re.MULTILINE | re.VERBOSE | (re.IGNORECASE if os.name == "nt" else 0),
    )

    new_body, count = pattern.subn(
        lambda m: (
            f"{m.group('prefix')}{m.group('quote')}DEFENSECLAW_GATEWAY_TOKEN{m.group('quote')}{m.group('suffix')}"
        ),
        body,
    )
    if count == 0:
        return None
    new_text = text[:body_start] + new_body + text[body_end:]
    return None if new_text == text else new_text


_GATEWAY_TOKEN_SPLIT_STEP_NAME = "give the DefenseClaw gateway its own token, separate from the OpenClaw token"


def _gateway_token_env_names_openclaw(raw: object) -> bool:
    gateway = raw.get("gateway") if isinstance(raw, dict) else None
    token_env = gateway.get("token_env") if isinstance(gateway, dict) else None
    if not isinstance(token_env, str):
        return False
    from defenseclaw.config import is_openclaw_gateway_token_env

    return is_openclaw_gateway_token_env(token_env)


def _openclaw_json_gateway_token(raw: object) -> str:
    """The gateway.auth.token of the openclaw.json config.yaml names, or ""."""
    claw = raw.get("claw") if isinstance(raw, dict) else None
    path = claw.get("config_file") if isinstance(claw, dict) else None
    if not isinstance(path, str) or not path.strip():
        home = claw.get("home_dir") if isinstance(claw, dict) else None
        home = home if isinstance(home, str) and home.strip() else "~/.openclaw"
        path = os.path.join(home, "openclaw.json")
    try:
        from defenseclaw.connector_paths import _read_openclaw_json, openclaw_gateway_token

        return openclaw_gateway_token(_read_openclaw_json(os.path.expanduser(path))).value.strip()
    except Exception:  # noqa: BLE001 - an unreadable openclaw.json proves nothing
        return ""


def _gateway_token_split_config(config_path: str) -> object | None:
    """The parsed config when the step may apply to it, else None.

    A Secure Client config and a managed enterprise one are left alone: the
    service owns their .env, and the gateway mints its own token at start.
    """
    text = _read_config_text(config_path) if os.path.isfile(config_path) else None
    if text is None or _guardrail_runtime_migration_is_managed(text):
        return None
    from defenseclaw.config_writer import secure_client_managed

    if secure_client_managed(text.encode("utf-8")):
        return None
    try:
        return yaml.safe_load(text) or {}
    except yaml.YAMLError:
        return None


def _gateway_token_split_pending(config_path: str, data_dir: str) -> bool:
    """Report an install whose master token is, or may become, the OpenClaw token."""
    raw = _gateway_token_split_config(config_path)
    if raw is None:
        return False
    if _gateway_token_env_names_openclaw(raw):
        return True
    from defenseclaw.connector_paths import is_secret_ref_text

    env = _parse_dotenv(os.path.join(data_dir, ".env"))
    master = env.get("DEFENSECLAW_GATEWAY_TOKEN", "").strip()
    openclaw = env.get("OPENCLAW_GATEWAY_TOKEN", "").strip()
    master = "" if is_secret_ref_text(master) else master
    openclaw = "" if is_secret_ref_text(openclaw) else openclaw
    if openclaw and (not master or master == openclaw):
        return True
    return bool(master) and master == _openclaw_json_gateway_token(raw)


def _migrate_gateway_token_split(ctx: MigrationContext) -> None:
    """Mint a DefenseClaw master token and repoint gateway.token_env.

    OPENCLAW_GATEWAY_TOKEN stays as it is: the gateway still connects to
    OpenClaw with it. The new DEFENSECLAW_GATEWAY_TOKEN replaces a missing one
    or one equal to the OpenClaw token. Connector hooks keep working: they
    authenticate with their own scoped tokens, and the gateway rewrites the
    shared hooks/.token copy when it starts.
    """
    config_path = ctx.active_config_path()
    raw = _gateway_token_split_config(config_path)
    if raw is None:
        return
    from defenseclaw.commands.cmd_setup import _ensure_master_gateway_token

    try:
        minted = _ensure_master_gateway_token(ctx.data_dir, openclaw_token=_openclaw_json_gateway_token(raw))
    except (click.ClickException, OSError) as exc:
        # The gateway mints the token at its next start; the upgrade goes on.
        ux.warn(f"could not write a DefenseClaw gateway token to .env ({type(exc).__name__}); "
                "the gateway generates one when it starts", indent="    ")
        minted = False
    if minted:
        ctx.changes.append(
            "generated DEFENSECLAW_GATEWAY_TOKEN, a DefenseClaw gateway token separate from the OpenClaw "
            "gateway token (OPENCLAW_GATEWAY_TOKEN now only connects the gateway to OpenClaw)"
        )
    if not _gateway_token_env_names_openclaw(raw):
        return
    text = _read_config_text(config_path)
    updated = _gateway_token_env_rewritten(text) if text is not None else None
    if updated is None:
        return
    from defenseclaw.config_writer import ACTOR_MIGRATION, ConfigWriteError, replace_document

    try:
        replace_document(updated.encode("utf-8"), ACTOR_MIGRATION, "gateway.token_env", path=config_path)
    except (ConfigWriteError, OSError, ValueError) as exc:
        raise MigrationError(f"could not repoint gateway.token_env in {config_path}: {exc}") from exc
    ctx.changes.append("repointed gateway.token_env from OPENCLAW_GATEWAY_TOKEN to DEFENSECLAW_GATEWAY_TOKEN")


def _pending_migration_steps(
    version: int,
    from_version: str | None,
    data_dir: str,
    config_path: str,
    current: int,
) -> list[tuple[str, Callable[[MigrationContext], None]]]:
    steps: list[tuple[str, Callable[[MigrationContext], None]]] = []
    if version < _FIRST_V8_CONFIG_VERSION:
        applied = _legacy_applied_versions(data_dir)
        if applied is None and not from_version:
            raise MigrationError(
                "this is a DefenseClaw 0.x install older than 0.8.5 and its version is unknown; "
                "re-run with --from-version X.Y.Z"
            )
        if applied is None:
            _warn_from_version_newer(from_version or "")
        for ver, desc, fn in MIGRATIONS:
            # The v8 conversion is what makes the config v8, so a pre-v8 config
            # always needs it, whatever the cursor or --from-version claims.
            if ver != _V8_IMPORT_VERSION:
                if applied is not None:
                    if ver in applied:
                        continue
                elif _ver_tuple(ver) <= _ver_tuple(from_version or "0"):
                    continue
            steps.append((f"0.x import {ver}: {desc}", fn))
        version = _FIRST_V8_CONFIG_VERSION
    for number in range(version, current):
        step = CONFIG_MIGRATIONS.get(number)
        if step is None:
            raise MigrationError(f"no migration from config_version {number} to {number + 1}")
        steps.append((f"config_version {number} → {number + 1}", _config_version_step(step, number + 1, config_path)))
    # Once config.yaml is on its target (the 8 -> 9 step folds the overlay
    # itself).
    if current >= 9 and not steps and _legacy_providers_overlay_pending(config_path, data_dir):
        steps.append((_PROVIDERS_FOLD_STEP_NAME, _fold_legacy_providers_overlay))
    if _connector_roster_pending(config_path, data_dir):
        steps.append(("update renamed and removed connectors", _migrate_connector_roster))
    if _gateway_token_split_pending(config_path, data_dir):
        steps.append((_GATEWAY_TOKEN_SPLIT_STEP_NAME, _migrate_gateway_token_split))
    return steps


def _legacy_cursor_open_paths(config_path: str) -> list[str]:
    """Find a saved ``open`` Cursor outage mode that 1.0.x setup may have written.

    DefenseClaw 1.0.0-1.0.3 setup saved ``open`` for an observe-mode Cursor,
    and ``guardrail fail-mode open`` or ``config set`` saved the same bytes;
    those releases did not record which one did. The value is kept (a saved
    mode wins, and 1.0.x Cursor in observe failed open in every tier) and the
    upgrade names it, so the operator can let the policy tier decide.
    """
    source = _read_config_text(config_path)
    if source is None or _guardrail_runtime_migration_is_managed(source):
        return []
    try:
        root = yaml.safe_load(source) or {}
    except yaml.YAMLError:
        return []
    guardrail = root.get("guardrail") if isinstance(root, dict) else None
    if not isinstance(guardrail, dict):
        return []
    mode = str(guardrail.get("mode") or "observe").strip().lower()
    paths: list[str] = []
    connectors = guardrail.get("connectors")
    cursor_entry = False
    if isinstance(connectors, dict):
        for name, entry in connectors.items():
            if str(name).strip().lower() != "cursor" or not isinstance(entry, dict):
                continue
            cursor_entry = True
            own_mode = str(entry.get("mode") or mode).strip().lower()
            if own_mode != "action" and str(entry.get("hook_fail_mode") or "").strip().lower() == "open":
                paths.append(f"guardrail.connectors.{name}.hook_fail_mode")
    # Old setup wrote the global value only for a Cursor without its own entry.
    if str(guardrail.get("connector") or "").strip().lower() == "cursor" and mode != "action" and not cursor_entry:
        if str(guardrail.get("hook_fail_mode") or "").strip().lower() == "open":
            paths.append("guardrail.hook_fail_mode")
    return paths


def _report_legacy_cursor_open(config_path: str, from_version: str) -> None:
    """Name a kept 1.0.x Cursor ``open`` whose author is unknown (no write)."""
    if not from_version or _version_before(from_version, (1, 0, 0)) or not _version_before(from_version, (1, 0, 4)):
        return
    for path in _legacy_cursor_open_paths(config_path):
        ux.warn(
            f"Cursor keeps its saved gateway-outage mode open ({path}). DefenseClaw {from_version} setup "
            "also saved this value on its own in observe mode, so it may not be your choice. A saved mode "
            "wins over the policy tier: strict does not close it. To let the policy tier decide, run: "
            f"defenseclaw config unset {path}"
        )


def _config_version_step(
    step: Callable[[MigrationContext], None],
    target: int,
    config_path: str,
) -> Callable[[MigrationContext], None]:
    def run(ctx: MigrationContext) -> None:
        from defenseclaw.config import source_config_version
        from defenseclaw.config_writer import ACTOR_MIGRATION, ConfigWriteError, replace_document

        step(ctx)
        if source_config_version(path=config_path) == target:
            return
        text = _read_config_text(config_path)
        if text is None or _CONFIG_VERSION_LINE.search(text) is None:
            raise MigrationError(f"{config_path} has no top-level config_version")
        updated = _CONFIG_VERSION_LINE.sub(f"config_version: {target}", text, count=1)
        try:
            replace_document(updated.encode("utf-8"), ACTOR_MIGRATION, f"config_version {target}", path=config_path)
        except (ConfigWriteError, OSError, ValueError) as exc:
            raise MigrationError(f"could not write config_version {target} to {config_path}: {exc}") from exc

    return run


def _legacy_applied_versions(data_dir: str) -> set[str] | None:
    """Return the 0.x cursor's applied versions, read-only; ``None`` if absent."""

    try:
        with open(os.path.join(data_dir, _LEGACY_STATE_FILE), encoding="utf-8") as stream:
            payload = json.load(stream)
    except (OSError, ValueError):
        return None
    applied = payload.get("applied") if isinstance(payload, dict) else None
    if isinstance(applied, dict):
        return {str(version) for version in applied}
    if isinstance(applied, list):
        return {str(item.get("version") if isinstance(item, dict) else item) for item in applied}
    return None


def _warn_from_version_newer(from_version: str) -> None:
    """Warn when ``--from-version`` cannot be the 0.x release that wrote the data.

    Only a 0.x config without a migration cursor reads the value (the steps up
    to it are skipped), so a release newer than this one is a mistake only
    here (GAP-1610). The installer passes the release it replaces, which is
    newer on a downgrade, where the value is unused: no warning (GAP-0348).
    """

    from defenseclaw import __version__

    if _ver_tuple(from_version)[:3] > _ver_tuple(__version__)[:3]:
        ux.echo(
            f"  ⚠ --from-version {from_version} is newer than this DefenseClaw ({__version__}), "
            "but this configuration is from a 0.x release: name the release that wrote it, for example 0.8.4.",
            err=True,
        )


def _configured_openclaw_home(config_path: str) -> str:
    try:
        with open(config_path, encoding="utf-8") as stream:
            raw = yaml.safe_load(stream)
    except (OSError, UnicodeError, yaml.YAMLError):
        raw = None
    from defenseclaw.sandbox_keys import sandbox_version_shape_error

    refused = sandbox_version_shape_error(raw)
    if refused is not None:
        raise MigrationError(refused[1])
    claw = raw.get("claw") if isinstance(raw, dict) else None
    home = claw.get("home_dir") if isinstance(claw, dict) else None
    return home if isinstance(home, str) and home.strip() else "~/.openclaw"


def _refresh_local_observability_bundle(data_dir: str, bundle_version: str) -> None:
    """Refresh an installed local observability stack to this release's files.

    Best effort: a failure leaves the previous bundle running and prints how
    to retry, because the gateway itself does not depend on the stack.
    """

    if not os.path.lexists(os.path.join(data_dir, "observability-stack")):
        return
    from defenseclaw.bundle_refresh import (
        LocalObservabilityUpgradeError,
        restart_upgraded_local_observability_stack,
        upgrade_local_observability_stack,
    )

    try:
        if os.name == "posix":
            backup_dir = _allocate_observability_v8_bundle_backup(data_dir)
        else:
            os.makedirs(os.path.join(data_dir, "backups"), exist_ok=True)
            backup_dir = tempfile.mkdtemp(prefix="observability-bundle-", dir=os.path.join(data_dir, "backups"))
        result = upgrade_local_observability_stack(data_dir, backup_dir, bundle_version=bundle_version)
        if result.restart_required:
            restarted = restart_upgraded_local_observability_stack(data_dir)
            if restarted.degraded_errors:
                raise LocalObservabilityUpgradeError("restart_degraded", "restart")
        if result.installed:
            ux.ok("Refreshed the local observability bundle", indent="    ")
    except (LocalObservabilityUpgradeError, ObservabilityV8UpgradeMigrationError, OSError) as exc:
        if getattr(exc, "code", "") == "docker_state_unknown":
            # GAP-1367: plain words, and nothing at all for a stack this
            # config no longer sends to.
            from defenseclaw.commands.cmd_setup_local_observability import _local_destination_enabled

            if not _local_destination_enabled(data_dir):
                return
            ux.warn(
                "the local observability stack was not refreshed: Docker could not be queried from this "
                "account (is it in the docker group?). Check it with: defenseclaw setup local-observability status",
                indent="    ",
            )
            return
        ux.warn(
            f"local observability bundle was not refreshed ({exc}); "
            "run 'defenseclaw setup local-observability status' to check it",
            indent="    ",
        )
