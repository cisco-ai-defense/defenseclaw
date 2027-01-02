# Copyright 2026 Cisco Systems, Inc. and its affiliates
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# SPDX-License-Identifier: Apache-2.0

"""The single config.yaml writer (Python side).

It follows the same protocol as the Go package
``internal/config/configwrite`` and takes the same ``config.yaml.lock``, so
the two interoperate:

1. Lock ``config.yaml.lock`` (``flock`` on POSIX, ``msvcrt.locking`` on byte 0
   on Windows) with a 10 s default timeout; on timeout raise
   :class:`ConfigLockBusyError`.
2. Read the current bytes and their sha256; when ``expect_sha256`` is given
   and differs, raise :class:`ConfigConflictError`.
3. Apply the changes as a comment-preserving YAML patch
   (``observability.v8_writer.mutate_v8_config``).
4. Validate the candidate with the Go canonical validator
   (``defenseclaw-gateway config-v8 validate``), falling back to
   ``load_validate_v8`` with a warning when the binary is missing.
5. Write atomically (temp file, fsync, rename, directory fsync; a failed
   directory fsync is an error).
6. Write ``config.generation.json`` with the generation incremented.
7. Release the lock. Callers that own an audit logger record the change
   (``defenseclaw config set`` does) from the returned :class:`WriteResult`.

The lock is reentrant within one thread (:func:`hold_lock`), so a
``Config.save`` inside ``locked_config_yaml`` joins the held lock.

On a managed (standalone enterprise) host both writers refuse unless the
actor is :data:`ACTOR_LIFECYCLE` or :data:`ACTOR_MIGRATION`
(:class:`ManagedConfigWriteError`, exit code 3 in the CLI).
"""

from __future__ import annotations

import copy
import hashlib
import json
import logging
import os
import re
import stat
import sys
import tempfile
import threading
from collections.abc import Callable, Iterable, Iterator
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import yaml

from defenseclaw import file_permissions, sandbox_keys
from defenseclaw.file_lock import FileLockTimeoutError, locked_file_update

LOCK_SUFFIX = ".lock"
GENERATION_FILE_NAME = "config.generation.json"
DEFAULT_LOCK_TIMEOUT_S = 10.0

ACTOR_MIGRATION = "migration"
ACTOR_LIFECYCLE = "lifecycle"
ACTOR_PREFIX_CLI = "cli:"
ACTOR_PREFIX_TUI = "tui:"
ACTOR_PREFIX_API = "api:"
ACTOR_PREFIX_SANDBOX = "sandbox:"
ACTOR_PREFIX_HAND_EDIT = "hand-edit:"

#: The runtime descriptor the enterprise lifecycle writes next to the managed
#: config.yaml. The folder that holds it is the lifecycle's, not the writer's.
MANAGED_RUNTIME_DESCRIPTOR = "managed-runtime.json"

#: Shown when a local writer is refused on a managed (standalone) device.
MANAGED_REFUSAL = (
    "This device is managed: change config.yaml in the admin config "
    "(MDM or management plane), not on the device"
)

#: Shown instead of "run defenseclaw init" on a managed (standalone) device.
MANAGED_NOT_INITIALIZED = (
    "This device is managed: DefenseClaw is configured by your administrator (MDM or management "
    "plane), so there is no per-user config to create and 'defenseclaw init' does not apply. "
    "Nothing was changed."
)

# Keys a running gateway applies only after a restart: the process-level
# keys, plus what its reload still treats as restart-required (claw, agent,
# routing and plugin_dir, read once at start; the guardrail listener and
# enablement; the hook self-heal settings; the enterprise sandbox runtime,
# enterprise.openshell). "*" matches one segment. Everything else is hot, the
# connector set (guardrail.connectors.<c>.enabled) too. The routing keys stay
# listed because the writer cannot see the classifier the gateway runs: `config
# set` says routing.enabled applies on reload, not on a restart, only when
# config.yaml names an in-gateway classifier (cmd_config, rel-1-0-10 GAP-1669). Mirrors
# internal/config/configwrite restartKeys, in the same order (a test compares
# them).
RESTART_KEYS = (
    "data_dir",
    "observability.local.path",
    "observability.local.judge_bodies_path",
    "gateway",
    "guardrail.host",
    "guardrail.port",
    "guardrail.enabled",
    "guardrail.connector",
    "guardrail.scanner_mode",
    "guardrail.retain_judge_bodies",
    "guardrail.hook_self_heal",
    "guardrail.hook_self_heal_debounce_ms",
    "guardrail.protected_files",
    "claw",
    "agent",
    "routing.port",
    "routing.version",
    "routing.remote",
    "routing.algorithm",
    "routing.enabled",
    "routing.classifier",
    "routing.models",
    "routing.signals",
    "routing.decisions",
    "plugin_dir",
    "deployment_mode",
    "enterprise.profile",
    "enterprise.network",
    "enterprise.openshell",
    "enterprise.sandbox",
    # The backend a sandbox runs on is read at start (M-CFG-7).
    "sandbox.backend",
    "sandbox.box",
    "enterprise.cowork_vm_sensor",
    "environment",
    "tenant_id",
    "workspace_id",
    "discovery_source",
    # Fleet keys that require a restart (MQTT connections, signing keys,
    # registration and verdict cache initialized at startup).
    "fleet.mqtt_broker_url",
    "fleet.mqtt_require_tls",
    "fleet.ota_key_env",
    "fleet.emergency_key_env",
    "fleet.device_key_env",
    "fleet.mqtt_user_env",
    "fleet.mqtt_pass_env",
    "fleet.auto_register",
    "fleet.verdict_cache_size",
    "fleet.enabled",
)

_log = logging.getLogger(__name__)


class ConfigWriteError(RuntimeError):
    """Base class for writer failures."""


class ConfigConflictError(ConfigWriteError):
    """config.yaml changed after the caller read it (``expect_sha256``)."""


class ConfigRollbackError(ConfigWriteError):
    """A failed write could not restore the preceding config bytes."""


class ConfigLockBusyError(ConfigWriteError):
    """Another DefenseClaw process is changing config.yaml."""


class ConfigUnparseableError(ConfigWriteError):
    """config.yaml on disk is not a YAML mapping, so a save that merges into
    it would keep only the changed fields (GAP-0370); nothing is written."""


class ManagedConfigWriteError(ConfigWriteError):
    """This device is managed; policy changes come from the management plane."""


@dataclass(frozen=True)
class Change:
    """One edit. ``path`` is dotted with ``[i]`` list indexes, for example
    ``asset_policy.skill.denied[0].name``. ``unset`` removes the key."""

    path: str
    value: Any = None
    unset: bool = False
    # For a rule override removal, discard empty parent maps up to this path.
    # Global connector entries stop at rules: an empty entry means enabled.
    # PRUNE_TO_TOP also removes a top-level section the unset leaves empty.
    prune_empty_to: str = ""


# ``Change.prune_empty_to`` that stops at the document: an empty top-level
# section goes too (GAP-0967).
PRUNE_TO_TOP = "<top>"


@dataclass(frozen=True)
class WriteResult:
    """A committed write: the new generation and the written sha256."""

    generation: int
    sha256: str
    changed: list[str] = field(default_factory=list)
    restart_required: list[str] = field(default_factory=list)
    #: The ``admission.mcp.actions`` the write added so what it chose
    #: compiles as written (:func:`_keep_chosen_admission`).
    pins: dict[tuple, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class GenerationState:
    """``config.generation.json``."""

    generation: int
    config_sha256: str
    actor: str
    written_at: str
    reason: str = ""
    generation_reset: bool = False


def lock_path(config_path: str | os.PathLike[str]) -> str:
    return os.fspath(config_path) + LOCK_SUFFIX


def generation_path(config_path: str | os.PathLike[str]) -> str:
    return str(Path(os.fspath(config_path)).parent / GENERATION_FILE_NAME)


def read_generation_state(config_path: str | os.PathLike[str]) -> GenerationState:
    """Read ``config.generation.json`` next to ``config_path``.

    Raises ``FileNotFoundError`` when it is missing and ``ValueError`` when it
    is not a JSON object.
    """
    with open(generation_path(config_path), encoding="utf-8") as handle:
        raw = json.load(handle)
    if not isinstance(raw, dict):
        raise ValueError(f"{GENERATION_FILE_NAME} is not a JSON object")
    return GenerationState(
        generation=int(raw.get("generation", 0)),
        config_sha256=str(raw.get("config_sha256", "")),
        actor=str(raw.get("actor", "")),
        written_at=str(raw.get("written_at", "")),
        reason=str(raw.get("reason", "")),
        generation_reset=raw.get("generation_reset") is True,
    )


def current_actor(prefix: str = ACTOR_PREFIX_CLI) -> str:
    """Return ``prefix`` + the OS user (``cli:alice``)."""
    try:
        if os.name == "nt":
            import ctypes

            name_buffer = ctypes.create_unicode_buffer(256)
            size = ctypes.c_uint32(len(name_buffer))
            if not ctypes.windll.advapi32.GetUserNameW(name_buffer, ctypes.byref(size)):
                raise OSError("GetUserNameW failed")
            name = name_buffer.value
        else:
            import pwd

            name = pwd.getpwuid(os.geteuid()).pw_name
    except (ImportError, OSError, KeyError, AttributeError):
        name = ""
    return prefix + (name or "unknown")


def restart_required(changed: list[str]) -> list[str]:
    """Return the paths in ``changed`` that need a gateway restart."""
    out = []
    for path in changed:
        try:
            segs = [str(p) for p in parse_path(path) if not isinstance(p, int)]
        except ValueError:
            segs = path.split(".")
        hot_reload_key = segs[:2] == ["gateway", "config_reload"] and segs[2:3] not in ([], ["mode"])
        if segs[:2] == ["gateway", "watcher"] or hot_reload_key:
            continue
        for key in RESTART_KEYS:
            parts = key.split(".")
            if all(k in ("*", p) for k, p in zip(parts, segs)):
                out.append(path)
                break
    return out


def apply(
    changes: list[Change],
    actor: str,
    reason: str,
    expect_sha256: str | None = None,
    *,
    path: str | os.PathLike[str] | None = None,
    timeout_s: float = DEFAULT_LOCK_TIMEOUT_S,
    check_candidate: Callable[[str, bytes], None] | None = None,
) -> WriteResult:
    """Apply ``changes`` to config.yaml (``path`` defaults to the active
    config) under the writer lock and return the new generation. Comments
    and key order are kept. When nothing changes, nothing is written.
    ``check_candidate`` inspects the final candidate under the writer lock."""

    def mutate(current: bytes, source_name: str) -> tuple[bytes, list[str]]:
        return _patch(current, changes, source_name)

    decided = [change.path for change in changes]
    return write_with(
        mutate, actor, reason, expect_sha256, path=path, timeout_s=timeout_s,
        decided=decided, check_candidate=check_candidate,
    )


def replace_document(
    raw: bytes,
    actor: str,
    reason: str,
    expect_sha256: str | None = None,
    *,
    path: str | os.PathLike[str] | None = None,
    timeout_s: float = DEFAULT_LOCK_TIMEOUT_S,
) -> WriteResult:
    """Write ``raw`` as the whole config.yaml after the same validation.
    Migrations and restores use it."""
    candidate = bytes(raw)

    def mutate(current: bytes, _source_name: str) -> tuple[bytes, list[str]]:
        return candidate, diff_documents(current, candidate)

    # A migration or a restore writes the bytes it was given: it chooses no
    # admission block, so an untouched 1.0.0-1.0.3 preset stays one.
    return write_with(mutate, actor, reason, expect_sha256, path=path, timeout_s=timeout_s, as_is=True)


Mutator = Callable[[bytes, str], "tuple[bytes, list[str]]"]


def write_with(
    mutate: Mutator,
    actor: str,
    reason: str,
    expect_sha256: str | None = None,
    *,
    path: str | os.PathLike[str] | None = None,
    timeout_s: float = DEFAULT_LOCK_TIMEOUT_S,
    verify: Callable[[str], None] | None = None,
    decided: Iterable[str] = (),
    as_is: bool = False,
    check_candidate: Callable[[str, bytes], None] | None = None,
) -> WriteResult:
    """Run one writer transaction: ``mutate(current_bytes, path)`` returns
    the candidate bytes and the changed paths. ``Config.save`` uses it to
    merge its modeled values inside the lock. ``verify(path)`` runs after the
    commit, still under the lock; when it raises, the previous bytes are
    restored (as a new generation) and the error re-raised. *decided* names
    the config keys the caller chose, also with an unchanged value; unless
    *as_is*, the candidate passes :func:`_keep_chosen_admission`.
    ``check_candidate`` runs after schema validation and before the write."""

    if not str(actor or "").strip():
        raise ConfigWriteError("a config writer actor is required")
    target = _resolve(path)
    refuse_when_managed(target, actor)
    with hold_lock(target, timeout_s=timeout_s):
        return _transact(
            target, mutate, actor, reason, expect_sha256, verify,
            None if as_is else list(decided), check_candidate,
        )


_held = threading.local()


@contextmanager
def hold_lock(path: str | os.PathLike[str], *, timeout_s: float | None = DEFAULT_LOCK_TIMEOUT_S) -> Iterator[None]:
    """Hold ``config.yaml.lock``; reentrant in the thread that holds it.

    ``timeout_s=None`` waits without a bound (the legacy
    ``locked_config_yaml`` contract). A timeout raises
    :class:`ConfigLockBusyError`.
    """
    target = os.path.abspath(os.fspath(path))
    held: dict[str, int] = getattr(_held, "paths", None) or {}
    _held.paths = held
    if held.get(target):
        held[target] += 1
        try:
            yield
        finally:
            held[target] -= 1
        return
    directory = os.path.dirname(target) or "."
    # The managed config folder is root-owned 0755 on purpose (every user's
    # hook reads it); a refused or lifecycle write must not tighten it.
    if not os.path.isfile(os.path.join(directory, MANAGED_RUNTIME_DESCRIPTOR)):
        file_permissions.make_private_directory(directory)
    stack = ExitStack()
    try:
        stack.enter_context(locked_file_update(target, timeout_seconds=timeout_s))
    except FileLockTimeoutError as exc:
        raise ConfigLockBusyError("another DefenseClaw process is changing config.yaml") from exc
    with stack:
        held[target] = 1
        try:
            yield
        finally:
            held.pop(target, None)


def _transact(
    target: str,
    mutate: Mutator,
    actor: str,
    reason: str,
    expect_sha256: str | None,
    verify: Callable[[str], None] | None,
    decided: list[str] | None,
    check_candidate: Callable[[str, bytes], None] | None,
) -> WriteResult:
    current, mode, exists = _read_current(target)
    digest = hashlib.sha256(current).hexdigest()
    if expect_sha256 and expect_sha256.lower() != digest:
        raise ConfigConflictError("config.yaml changed since it was read")
    if managed_refuses(current, actor):
        raise ManagedConfigWriteError(MANAGED_REFUSAL)
    candidate, changed = mutate(current, target)
    pins: dict[tuple, Any] = {}
    if decided is not None:
        candidate, pins = _keep_chosen_admission(current, candidate, decided, target)
        changed = [*changed, *(p for p in map(format_path, pins) if p not in changed)]
    if exists and candidate == current:
        if verify is not None:
            verify(target)
        return WriteResult(_current_generation(target), digest, [], [])
    validate_candidate(target, candidate)
    if check_candidate is not None:
        check_candidate(target, candidate)
    if decided is not None:
        # Every ordinary write that turns protection on is judged here, whatever
        # check the caller also supplies, so no command can save a roster the
        # gateway refuses to boot (GAP-0588). A migration or restore (as_is)
        # writes the bytes it was given.
        from defenseclaw.guardrail_roster import check_guardrail_activation

        check_guardrail_activation(target, candidate)
    # A hand edit does not take config.yaml.lock. Recheck the exact source
    # bytes after validation before installing the candidate.
    latest, _, latest_exists = _read_current(target)
    if latest_exists != exists or latest != current:
        raise ConfigConflictError("config.yaml changed since it was read")
    try:
        _write_durable(target, candidate, mode)
        state = record_generation(target, hashlib.sha256(candidate).hexdigest(), actor, reason)
    except Exception as exc:
        if not _undo_failed_commit(target, candidate, current, mode, exists):
            raise ConfigRollbackError(f"config write failed and could not be rolled back: {exc}") from exc
        raise
    if verify is not None:
        try:
            verify(target)
        except Exception:
            if exists:
                _write_durable(target, current, mode)
                record_generation(target, digest, actor, f"rollback: {reason}")
            else:
                os.unlink(target)
            raise
    _refresh_derived_files(target, candidate)
    return WriteResult(state.generation, state.config_sha256, changed, restart_required(changed), pins)


def _keep_chosen_admission(
    current: bytes, candidate: bytes, decided: list[str], source_name: str,
) -> tuple[bytes, dict[tuple, Any]]:
    """GAP-1488: the one step every policy source passes before a verdict
    table is built. Go and Python compile admission only from config.yaml,
    and every DefenseClaw write of it commits here: config set and unset,
    guardrail apply, policy activate, load and the delete fallback, policy
    edit, TUI Setup and the whole-document setup writers.

    Both compilers read the pre-1.0.4 default preset's MCP shape as the
    untouched 1.0.0-1.0.3 preset and compile MCP HIGH, MEDIUM and LOW as
    warn. A write that chooses admission (a *decided* key, or a changed key
    that rule reads) gets the pins of
    :func:`~defenseclaw.enforce.admission.legacy_default_mcp_pins`, so what
    it chose compiles as written and an explicit quarantine is never
    compiled as a warning. A write that leaves admission as it was changes
    nothing. Migrations and restores (``as_is``) skip this step."""
    from defenseclaw.enforce.admission import legacy_default_mcp_pins
    from defenseclaw.observability.v8_yaml import V8YAMLMutation, prepare_v8_yaml_write

    try:
        before = _parse_config_document(current) if current.strip() else None
        after = _parse_config_document(candidate) if candidate.strip() else None
        paths = []
        for path in decided:
            try:
                paths.append(parse_path(path))
            except ValueError:
                continue
        pins = legacy_default_mcp_pins(before, after, paths)
    except (ValueError, yaml.YAMLError):
        return candidate, {}  # the validator refuses what does not parse
    if not pins:
        return candidate, {}
    mutations = _ordered_mutations([V8YAMLMutation.set(parts, value) for parts, value in pins.items()])
    return prepare_v8_yaml_write(candidate, mutations, source_name=source_name, any_path=True).candidate, pins


def _undo_failed_commit(target: str, candidate: bytes, previous: bytes, mode: int, existed: bool) -> bool:
    """Restore the preceding config without overwriting another writer."""
    try:
        current, _, current_exists = _read_current(target)
        if current_exists == existed and current == previous:
            return True
        if not current_exists or current != candidate:
            return False
        if existed:
            _write_durable(target, previous, mode)
        else:
            os.unlink(target)
    except (OSError, ConfigWriteError) as exc:
        _log.warning("config writer: could not restore config.yaml after a failed write: %s", exc)
        return False
    return True


def _refresh_derived_files(target: str, candidate: bytes) -> None:
    """Post-commit: re-render custom-providers.json from ``llm_providers``.

    The commit already happened, so a failure here only leaves the derived
    file stale, which doctor reports (and ``doctor --fix`` re-renders).
    """
    try:
        from types import SimpleNamespace

        from defenseclaw import derived_providers
        from defenseclaw.config import _merge_llm_providers

        document = _parse_config_document(candidate) or {}
        if not isinstance(document, dict):
            return
        data_dir = os.path.expanduser(_data_dir_for(target, candidate))
        shim = SimpleNamespace(data_dir=data_dir, llm_providers=_merge_llm_providers(document.get("llm_providers")))
        derived_providers.refresh(shim)
    except Exception as exc:  # noqa: BLE001 - the config commit stands
        _log.warning("config writer: custom-providers.json was not re-rendered: %s", exc)


def _parse_config_document(raw: bytes) -> Any:
    """Use the same v8/v9 YAML scalar rules as Config.load and the gateway."""
    from defenseclaw.config import parse_config_yaml

    return parse_config_yaml(raw.decode("utf-8")) if raw.strip() else {}


def _resolve(path: str | os.PathLike[str] | None) -> str:
    if path is None:
        from defenseclaw.config import config_path

        path = config_path()
    return os.path.abspath(os.fspath(path))


def _read_current(target: str) -> tuple[bytes, int, bool]:
    try:
        info = os.lstat(target)
    except FileNotFoundError:
        return b"", 0o600, False
    if stat.S_ISLNK(info.st_mode):
        raise ConfigWriteError("refusing to edit config.yaml through a symbolic link")
    if not stat.S_ISREG(info.st_mode):
        raise ConfigWriteError("config.yaml must be a regular file")
    with open(target, "rb") as handle:
        return handle.read(), stat.S_IMODE(info.st_mode), True


def _current_generation(target: str) -> int:
    try:
        return read_generation_state(target).generation
    except (OSError, ValueError):
        return 0


_GENERATION_COUNTER = re.compile(rb'"generation"\s*:\s*([0-9]{1,20})')


def _salvage_generation(target: str) -> int:
    """Return the counter a corrupt ``config.generation.json`` still holds, or 0."""
    try:
        with open(generation_path(target), "rb") as handle:
            match = _GENERATION_COUNTER.search(handle.read())
    except OSError:
        return 0
    return int(match.group(1)) if match else 0


def record_generation(target: str, sha256: str, actor: str, reason: str) -> GenerationState:
    """Advance ``config.generation.json`` for bytes already at ``target``.

    For writers that install config.yaml under their own transaction while
    holding ``config.yaml.lock`` (the v8 activation, the upgrade import).
    """
    previous = 0
    reset = False
    try:
        previous = read_generation_state(target).generation
    except (OSError, ValueError):
        reset = True
        # A truncated or hand-broken file may still carry its counter; never
        # go backwards from it (the Go writer salvages it the same way).
        previous = _salvage_generation(target)
    state = GenerationState(
        generation=previous + 1,
        config_sha256=sha256,
        actor=actor,
        written_at=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        reason=reason,
        generation_reset=reset,
    )
    payload: dict[str, Any] = {
        "generation": state.generation,
        "config_sha256": state.config_sha256,
        "actor": state.actor,
    }
    if reason:
        payload["reason"] = reason
    payload["written_at"] = state.written_at
    if reset:
        payload["generation_reset"] = True
    _write_durable(generation_path(target), (json.dumps(payload, indent=2) + "\n").encode("utf-8"), 0o600)
    return state


def _write_durable(target: str, data: bytes, mode: int) -> None:
    """Temp file in the same directory (mode kept, protected before the
    bytes land), fsync, rename (MoveFileExW write-through on Windows), then
    an fsync of the directory on POSIX. Every failure is an error."""

    directory = os.path.dirname(target) or "."
    # Narrow-only mirror of the existing mode (0600, or 0640 for a
    # group-readable file; a stricter 0400 stays 0400).
    target_mode = mode & 0o600 or 0o600
    if target_mode == 0o600 and mode & 0o077 == 0o040:
        target_mode = 0o640
    owner = None
    if os.name != "nt":
        try:
            prior = os.stat(target, follow_symlinks=False)
        except FileNotFoundError:
            pass
        else:
            if stat.S_ISREG(prior.st_mode):
                owner = (prior.st_uid, prior.st_gid)
    fd, staged = tempfile.mkstemp(prefix=f".{os.path.basename(target)}.", suffix=".tmp", dir=directory)
    try:
        if owner is not None:
            staged_stat = os.fstat(fd)
            if (staged_stat.st_uid, staged_stat.st_gid) != owner:
                os.fchown(fd, *owner)
        file_permissions.set_file_mode(fd, staged, target_mode, set_owner=True)
        with os.fdopen(fd, "wb") as stream:
            fd = -1
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        file_permissions.replace_file_durable(staged, target)
        staged = ""
    finally:
        if fd != -1:
            try:
                os.close(fd)
            except OSError:
                pass
        if staged:
            try:
                os.unlink(staged)
            except OSError:
                pass


# ---------------------------------------------------------------------------
# Managed gate


def _standalone_profile(document: dict[str, Any]) -> bool:
    pinned = os.environ.get("DEFENSECLAW_ENTERPRISE_PROFILE", "").strip().lower()
    enterprise = document.get("enterprise") if isinstance(document, dict) else None
    configured = ""
    if isinstance(enterprise, dict):
        configured = str(enterprise.get("profile") or "").strip().lower()
    # As Go (managed.ResolveEnterpriseProfile / StandaloneManagedSource): a
    # pin that contradicts the document's declared profile does not
    # reclassify the host; the document decides.
    if pinned and configured and pinned != configured:
        pinned = ""
    profile = pinned or configured or ("standalone" if sys.platform.startswith("linux") else "secure_client")
    return profile == "standalone"


def machine_managed_standalone() -> bool:
    """Whether this computer is a managed standalone host: the enterprise
    lifecycle published its runtime descriptor (Linux, macOS) or the Windows
    marker with the standalone profile. Any account's CLI sees it, so a
    standard user's per-user config cannot opt out of the managed gate.
    Secure Client hosts publish neither, so their path is unchanged."""
    from defenseclaw.upgrade_shim import managed_deployment

    deployment = managed_deployment()
    return bool(deployment) and (os.name != "nt" or str(deployment).strip().lower() == "standalone")


def managed_leftover_config() -> str:
    """The per-user config.yaml a managed standalone host does not use, or "".

    A per-user install left on a managed computer answered config get,
    guardrail mode, status and doctor from its own config and gateway as if
    they were the policy, and printed per-user remedies the host refuses
    (GAP-0986, GAP-0987). The managed config declares managed_enterprise;
    any other config.yaml this account reads is such a leftover.
    """
    if not machine_managed_standalone():
        return ""
    from defenseclaw.config import _DECLARES_MANAGED, config_path

    path = config_path()
    try:
        if not path.is_file():
            return ""
        with open(path, encoding="utf-8", errors="replace") as handle:
            if _DECLARES_MANAGED.search(handle.read(1 << 20)):
                return ""
    except OSError:
        return ""
    return str(path)


def managed_leftover_message(path: str) -> str:
    """Why a command does not answer from a leftover per-user install on a
    managed device, and what to do instead."""
    from defenseclaw.upgrade_shim import managed_lifecycle_command

    lifecycle = managed_lifecycle_command()
    admin = f" An administrator checks the policy with: sudo {lifecycle} status." if lifecycle else ""
    return (
        "This device is managed: the gateway enforces your administrator's config, not the per-user "
        f"DefenseClaw install this account still has ({path}). Its settings and its gateway are not used "
        "on this device, so this command does not report them. Remove that install with: "
        f"defenseclaw uninstall --all --binaries --yes.{admin} Nothing was changed."
    )


def _managed_document(current: bytes) -> tuple[bool, dict[str, Any]]:
    """Whether config bytes (or ``DEFENSECLAW_DEPLOYMENT_MODE``) say managed
    enterprise, with the parsed document."""
    from defenseclaw.config import DEPLOYMENT_MODE_ENV, _is_managed_enterprise_mode

    try:
        document = _parse_config_document(current)
    except (UnicodeDecodeError, yaml.YAMLError):
        document = {}
    if not isinstance(document, dict):
        document = {}
    managed = _is_managed_enterprise_mode(os.environ.get(DEPLOYMENT_MODE_ENV)) or _is_managed_enterprise_mode(
        str(document.get("deployment_mode") or "")
    )
    return managed, document


def standalone_managed(current: bytes) -> bool:
    """Whether this computer, config bytes or ``DEFENSECLAW_DEPLOYMENT_MODE``
    describe a managed deployment on the standalone profile. Secure Client
    hosts are not standalone, so their path is unchanged."""
    if machine_managed_standalone():
        return True
    managed, document = _managed_document(current)
    return managed and _standalone_profile(document)


def secure_client_document(document: Any) -> bool:
    """Whether a parsed config (or ``DEFENSECLAW_DEPLOYMENT_MODE``) describes a
    managed device on the Secure Client profile, as Go v9SecureClientDocument."""
    from defenseclaw.config import DEPLOYMENT_MODE_ENV, _is_managed_enterprise_mode

    if not isinstance(document, dict) or machine_managed_standalone():
        return False
    managed = _is_managed_enterprise_mode(os.environ.get(DEPLOYMENT_MODE_ENV)) or _is_managed_enterprise_mode(
        str(document.get("deployment_mode") or "")
    )
    return managed and not _standalone_profile(document)


def secure_client_managed(current: bytes) -> bool:
    """Whether config bytes (or ``DEFENSECLAW_DEPLOYMENT_MODE``) describe a
    managed device on the Secure Client profile."""
    if machine_managed_standalone():
        return False
    managed, document = _managed_document(current)
    return managed and not _standalone_profile(document)


def managed_refuses(current: bytes, actor: str) -> bool:
    """The writer's managed gate: a standalone managed host refuses every
    actor but the lifecycle and migrations."""
    if actor in (ACTOR_LIFECYCLE, ACTOR_MIGRATION):
        return False
    return standalone_managed(current)


def refuse_when_managed(path: str | os.PathLike[str], actor: str | None = None) -> None:
    """Raise :class:`ManagedConfigWriteError` when the managed gate would refuse
    this writer, before it takes ``config.yaml.lock`` or touches the folder: a
    refused writer leaves nothing behind (an empty lock file in a service-owned
    folder). The locked transaction checks the same gate again."""
    try:
        current, _mode, _exists = _read_current(_resolve(path))
    except (ConfigWriteError, OSError):
        return  # the locked transaction reports it
    if managed_refuses(current, actor or current_actor(ACTOR_PREFIX_CLI)):
        raise ManagedConfigWriteError(MANAGED_REFUSAL)


# ---------------------------------------------------------------------------
# Validation


_warned_python_only = False


def _use_go_validator() -> bool:
    """Whether the canonical Go validator is available (tests stub this)."""
    try:
        from defenseclaw.gateway import resolve_trusted_gateway_binary

        return bool(resolve_trusted_gateway_binary())
    except Exception:  # noqa: BLE001 - an unsafe or missing binary falls back below
        return False


def _validate_sandbox_floors_candidate(candidate: bytes) -> None:
    """The sandbox floor refusals (config.validate_sandbox_floors, the Go
    loader's) for a candidate the Go validator can't check. Without it a
    value the loader refuses, such as max_silence_after: 30s, was written and
    the next load failed with a traceback."""
    from defenseclaw.config import validate_sandbox_floors

    try:
        raw = yaml.safe_load(candidate)
    except yaml.YAMLError:
        return  # load_validate_v8 reports the syntax
    try:
        validate_sandbox_floors(raw)
    except ValueError as exc:
        raise ConfigWriteError(f"config.yaml change rejected: {exc}") from exc


def validate_candidate(target: str, candidate: bytes) -> None:
    """Validate candidate bytes before any write: the Go canonical validator
    (``defenseclaw-gateway config-v8 validate``) on a private sibling copy,
    or ``load_validate_v8`` with a warning when the binary is missing."""
    from defenseclaw.observability.v8_config import load_validate_v8

    load_validate_v8(candidate, source_name=target)
    if not _use_go_validator():
        global _warned_python_only
        if not _warned_python_only:
            _warned_python_only = True
            _log.warning("defenseclaw-gateway is not installed; config.yaml is validated by the Python checks only")
        _validate_sandbox_floors_candidate(candidate)
        return
    from defenseclaw.config_inspect import ConfigInspectError, inspect_v8_config

    directory = os.path.dirname(target) or "."
    fd, staged = tempfile.mkstemp(prefix=f".{os.path.basename(target)}.candidate-", suffix=".yaml", dir=directory)
    try:
        file_permissions.set_file_mode(fd, staged, 0o600, set_owner=True)
        with os.fdopen(fd, "wb") as stream:
            fd = -1
            stream.write(candidate)
        try:
            inspect_v8_config("validate", config_path=staged, data_dir=_data_dir_for(target, candidate))
        except ConfigInspectError as exc:
            raise ConfigWriteError(f"config.yaml change rejected: {exc}") from exc
    finally:
        if fd != -1:
            os.close(fd)
        try:
            os.unlink(staged)
        except OSError:
            pass


_REASON_CODE = re.compile(r"^\[(?P<code>[A-Za-z0-9_-]+)\]\s*(?P<text>.*)$", re.S)
_RULE_PACK_PREFIX = re.compile(r'^config rule pack (?P<dir>"[^"]*"|\S+): ')
# The loader's reason for a YAML file below a folder that is neither rules nor
# judge (a copy of another pack placed inside this one): the folder, relative.
_STRAY_PACK_FOLDER = re.compile(r"^rule pack inventory_unexpected at (?P<first>[^/\\:]+)/")
_SCHEMA_WORDS = (
    ("correct the field using the configuration schema and reference", "check the value and its documented format"),
    ("use the value type documented by the configuration schema", "use the value type the reference documents"),
)


def _stray_pack_folder(reason: str) -> tuple[str, str] | None:
    """The pack folder and the full path of the stray folder in it, from a loader reason.

    The reason names the stray folder relative to the pack (``default/judge/x.yaml``)
    after a ``config rule pack "<dir>": `` prefix; None when it names no such folder.
    """
    prefix = _RULE_PACK_PREFIX.match(reason)
    if not prefix:
        return None
    stray = _STRAY_PACK_FOLDER.match(reason[prefix.end() :])
    if not stray or stray.group("first") in {"rules", "judge", ".", ".."}:
        return None
    pack = prefix.group("dir")
    if pack.startswith('"'):
        try:
            pack = json.loads(pack)
        except ValueError:
            pack = pack.strip('"')
    pack = pack.rstrip("/\\")
    if not pack:
        return None
    separator = "\\" if "\\" in pack else "/"
    return pack, pack + separator + stray.group("first")


def pack_pin_repair(message: str, *, files_digest: str = "<files digest>") -> str:
    """Return the narrow pin repair when a changed custom pack blocks a write."""
    if "does not match" not in message or "digest" not in message:
        return ""
    match = re.search(r"guardrail\.custom_packs\.([A-Za-z0-9_.-]+)\.digest", message)
    if not match:
        return ""
    return (
        f"defenseclaw config set guardrail.custom_packs.{match.group(1)}.digest "
        f"sha256:{files_digest}"
    )


_CASCADE_LANE_KEY = re.compile(r"^guardrail\.cascade\.lanes\.(effects|secret_flow|nonshell|code_ast)$")
# The lanes that do not take on, shadow and off, with the values they take.
_CASCADE_LANE_VALUES = {"secret_flow": "off, shadow", "code_ast": "off, shadow, alert, block"}


def _cascade_lane_refusal(name: str, lane: str, value: Any) -> str:
    """Why a cascade lane value is refused, as the gateway words it (GAP-0546).

    The secret_flow lane ships shadow-only, so "on" is a valid spelling that
    this release does not offer: say that, not "not in the expected format".
    Mirrors internal/config/cascade_lanes.go Validate.
    """
    allowed = _CASCADE_LANE_VALUES.get(lane, "on, shadow, off")
    if lane == "secret_flow" and isinstance(value, str) and value.strip().lower() == "on":
        return f'{name} "{value}" is not available: the lane ships shadow-only; allowed: {allowed}.'
    return f"{name} must be one of {allowed}."


def plain_error(exc: BaseException, *, value: Any = None, directory: str = "") -> str:
    """:func:`_plain_error_text` plus the advice the gateway check attached (GAP-0099)."""
    text = _plain_error_text(exc, value=value, directory=directory)
    note = getattr(exc.__cause__, "note", "") or getattr(exc, "note", "")
    return text + note if isinstance(note, str) and note and note not in text else text


def _plain_error_text(exc: BaseException, *, value: Any = None, directory: str = "") -> str:
    """A refused change in plain words: the key and what to do about it.

    The validators report a JSON path, a bracketed error code and pointers to
    "the canonical v8 schema"; none of that helps someone who typed
    ``config set``. The Go decision stands; this only says it plainly (the
    same wording ``config validate`` uses for the schema errors).
    """
    from defenseclaw.config_inspect import ConfigInspectError
    from defenseclaw.observability.v8_config import V8ConfigError

    if isinstance(exc, OSError):
        import errno

        directory = directory or os.path.dirname(exc.filename or "") or "the configuration directory"
        reason = {
            errno.EACCES: "permission denied",
            errno.EPERM: "permission denied",
            errno.ENOSPC: "no space left on the device",
            errno.EFBIG: "not enough space to save the configuration",
        }.get(exc.errno, exc.strerror or "write failed")
        return f"cannot write in {directory}: {reason}"
    cause = exc.__cause__ if isinstance(exc.__cause__, ConfigInspectError | V8ConfigError) else exc
    if isinstance(cause, ConfigInspectError) and cause.field_path and cause.reason:
        path, reason = cause.field_path, cause.reason
    elif isinstance(cause, V8ConfigError):
        path, reason = cause.path, f"[{cause.keyword}] {cause.corrective_action}"
    else:
        return str(exc)
    for internal, plain in _SCHEMA_WORDS:
        reason = reason.replace(internal, plain)
    name = path.split(" (line", 1)[0].strip()
    name = name[2:] if name.startswith("$.") else ("config.yaml" if name == "$" else name)
    match = _REASON_CODE.match(reason.strip())
    code, text = (match.group("code"), match.group("text")) if match else ("", reason.strip())
    if (code == "maxLength" or "maxLength constraint" in text) and isinstance(value, str):
        # The field's own limit, not one fixed number (GAP-1040).
        limit = re.search(r"at most (\d+) characters", text)
        bound = f"longer than {limit.group(1)} characters" if limit else "longer than the field allows"
        return f"{name} is {bound} (it has {len(value)})"
    parts = [part.strip() for part in text.split("; ") if part.strip()]
    if code == "config_semantic_invalid" and parts:
        stray = _stray_pack_folder(parts[0])
        if stray:
            # GAP-1566: lead with the folder to move or remove, by its full path, not the check name.
            return (
                f"{name}: the rule pack {stray[0]} holds the folder {stray[1]}, which does not belong in a rule pack "
                f"(a copy of another pack placed inside this one?). Move {stray[1]} out of the rule-pack folder "
                "or remove it, then run the command or installer again."
            )
        detail = _RULE_PACK_PREFIX.sub("", parts[0])
        sentence = detail if detail.startswith(name) else f"{name}: {detail}"
        actions = [part for part in parts[1:] if not part.startswith("expected ")]
        message = sentence + "." + "".join(f" {part[:1].upper()}{part[1:]}." for part in actions)
        repair = pack_pin_repair(text)
        if repair:
            message += f" Re-pin the edited pack: {repair}."
        if "rule-pack directory does not exist" in text:
            # A pack folder deleted while the config still selects it blocks every other change too (GAP-0261).
            message += " To stop using the deleted pack: defenseclaw guardrail use-pack default."
        return message
    lane = _CASCADE_LANE_KEY.match(name)
    if lane and code in ("enum", "pattern"):
        # The schema refuses a lane value by its enum (exact values); say why as
        # the gateway does (GAP-0546).
        return _cascade_lane_refusal(name, lane.group(1), value)
    if code == "pattern":
        if name in ("openshell.trusted_ca_bundle", "sandbox.openshell.trusted_ca_bundle"):
            return f"{name} must be an absolute path or start with ~/ (for example, ~/proxy-root-ca.pem)."
        if name == "update.source":
            # http:// is refused on purpose: release files come over TLS only (GAP-1065).
            return (
                f"{name} must be an https:// URL (for example, https://mirror.example.com/defenseclaw), "
                "or empty for the official releases."
            )
        hint = " (sha256: followed by 64 hex digits)" if name.endswith("digest") else ""
        # A pattern of plain words (block_at) names them in the corrective action.
        allowed = text if text.startswith("use one of ") else ""
        sentence = f"{name} is not in the expected format{hint}."
        return sentence + (f" {allowed[:1].upper()}{allowed[1:]}." if allowed else "")
    from defenseclaw.commands.cmd_config import _plain_v8_issue

    return _plain_v8_issue(None, path, reason)


def _data_dir_for(target: str, candidate: bytes) -> str:
    try:
        document = _parse_config_document(candidate) or {}
    except (UnicodeDecodeError, yaml.YAMLError):
        document = {}
    value = document.get("data_dir") if isinstance(document, dict) else None
    if isinstance(value, str) and value.strip():
        return value.strip()
    from defenseclaw.config import default_data_path

    return str(default_data_path())


# ---------------------------------------------------------------------------
# Paths and patches

_SEGMENT = re.compile(r'\["((?:[^"\\]|\\.)*)"\]|\[(\d+)\]|([^.\[\]]+)')


def parse_path(path: str) -> tuple[str | int, ...]:
    """Split ``a.b[0]["c.d"]`` into ``("a", "b", 0, "c.d")``."""
    parts: list[str | int] = []
    position = 0
    expect_key = True
    while position < len(path):
        if path[position] == ".":
            if expect_key:
                raise ValueError(f"empty segment in config path {path!r}")
            expect_key = True
            position += 1
            continue
        match = _SEGMENT.match(path, position)
        if match is None:
            raise ValueError(f"invalid config path {path!r}")
        quoted, index, key = match.groups()
        if key is not None:
            if not expect_key:
                raise ValueError(f"missing '.' before {key!r} in config path {path!r}")
            parts.append(key)
        elif index is not None:
            parts.append(int(index))
        else:
            parts.append(json.loads(f'"{quoted}"'))
        expect_key = False
        position = match.end()
    if not parts or expect_key or not isinstance(parts[0], str):
        raise ValueError(f"invalid config path {path!r}")
    return tuple(parts)


def format_path(parts: tuple[str | int, ...]) -> str:
    out = ""
    for part in parts:
        if isinstance(part, int):
            out += f"[{part}]"
        elif re.fullmatch(r"[A-Za-z0-9_-]+", part):
            out += ("." if out else "") + part
        else:
            out += "[" + json.dumps(part) + "]"
    return out


_MISSING = object()


def _lookup(document: Any, parts: tuple[str | int, ...]) -> Any:
    current = document
    for part in parts:
        if isinstance(part, int):
            if not isinstance(current, list) or part >= len(current):
                return _MISSING
            current = current[part]
        else:
            if not isinstance(current, dict) or part not in current:
                return _MISSING
            current = current[part]
    return current


def _check_destination_index(document: Any, path: str, parts: tuple[str | int, ...]) -> None:
    """Refuse a field of a destination config.yaml does not list.

    Writing it would append a half-written entry that the schema then rejects
    with a oneOf message, so say what config get says: the index is out of
    range (GAP-0154). A whole new destination is written at index len().
    """
    if len(parts) < 4 or parts[:2] != ("observability", "destinations") or not isinstance(parts[2], int):
        return
    listed = _lookup(document, parts[:2])
    count = len(listed) if isinstance(listed, list) else 0
    if parts[2] >= count:
        noun = "destination" if count == 1 else "destinations"
        raise ConfigWriteError(
            f"{path}: the index is out of range (config.yaml lists {count} {noun}); "
            "add a destination with 'defenseclaw setup observability add'"
        )


def _check_scalar_parent(document: Any, path: str, parts: tuple[str | int, ...], value: Any) -> None:
    """Refuse a field under a key that config.yaml stores as one value.

    ``admission.skill.actions.high: block`` is a shorthand, not a set of
    fields, so ``admission.skill.actions.high.install`` has nowhere to go.
    The YAML patcher refused it with unreachable_mutation_path and named
    neither the stored value nor the form that works (GAP-0943): setting the
    whole key with --json.
    """
    current = document
    for depth, part in enumerate(parts[:-1]):
        if isinstance(part, int):
            if not isinstance(current, list) or part >= len(current):
                return
        elif not isinstance(current, dict) or part not in current:
            return
        current = current[part]
        if isinstance(current, (dict, list)):
            continue
        parent = format_path(parts[: depth + 1])
        rest = parts[depth + 1 :]
        from defenseclaw.enforce.admission import shorthand_fields

        fields = shorthand_fields(current) if len(rest) == 1 else None
        if fields is not None and rest[0] in fields:
            # The shorthand's own install/file/runtime, with this one changed.
            example: Any = {**fields, rest[0]: value}
            leftover = ""
        else:
            example = value
            for item in reversed(rest):
                example = {item: example} if isinstance(item, str) else [example]
            leftover = " (the fields you leave out take their defaults)"
        stored = "an empty value" if current is None else f"the single value {json.dumps(current)}"
        raise ConfigWriteError(
            f"{parent} is stored as {stored}, not as separate fields, so {path} cannot be set on its own. "
            f"Set the whole {parent} instead{leftover}: "
            f"defenseclaw config set --json {parent} '{json.dumps(example)}'"
        )


def _same_config_value(before: Any, after: Any) -> bool:
    """Treat a value as unchanged only when its types match throughout."""
    if type(before) is not type(after):
        return False
    if isinstance(before, dict):
        return before.keys() == after.keys() and all(_same_config_value(before[key], after[key]) for key in before)
    if isinstance(before, list):
        return len(before) == len(after) and all(_same_config_value(a, b) for a, b in zip(before, after))
    return before == after


def _ordered_mutations(mutations: list[Any]) -> list[Any]:
    """Apply list-item removals last, deepest and highest indexed first."""
    from defenseclaw.observability.v8_yaml import DELETE

    ordinary = []
    indexed_deletes = {}
    for mutation in mutations:
        if mutation.value is DELETE and isinstance(mutation.path[-1], int):
            indexed_deletes[mutation.path] = mutation
        else:
            ordinary.append(mutation)
    return ordinary + sorted(
        indexed_deletes.values(),
        key=lambda mutation: (len(mutation.path), mutation.path[-1]),
        reverse=True,
    )


def _set_in_document(document: Any, parts: tuple[str | int, ...], value: Any) -> None:
    """Write ``value`` at ``parts`` of the parsed document, creating maps on
    the way; a path through a list or a non-map value is left alone."""
    if not isinstance(document, dict) or not parts or any(not isinstance(part, str) for part in parts):
        return
    node = document
    for part in parts[:-1]:
        child = node.get(part)
        if child is None:
            child = node[part] = {}
        if not isinstance(child, dict):
            return
        node = child
    node[parts[-1]] = copy.deepcopy(value)


def _patch(current: bytes, changes: list[Change], source_name: str) -> tuple[bytes, list[str]]:
    from defenseclaw.observability.v8_yaml import V8YAMLMutation, prepare_v8_yaml_write

    document = _parse_config_document(current)
    mutations = []
    changed: list[str] = []
    version = sandbox_keys.document_config_version(document) if current.strip() else _new_document_version()
    for change in changes:
        change = _sandbox_change(version, change)
        parts = parse_path(change.path)
        before = _lookup(document, parts)
        if change.unset:
            if before is _MISSING:
                continue
            if change.prune_empty_to:
                stop = () if change.prune_empty_to == PRUNE_TO_TOP else parse_path(change.prune_empty_to)
                # Delete an empty child of the stop scope, never the scope itself.
                # An assigned guardrail profile remains valid even when it is {}.
                while len(parts) > len(stop) + 1 and parts[: len(stop)] == stop:
                    parent = _lookup(document, parts[:-1])
                    if not isinstance(parent, dict) or len(parent) != 1 or parts[-1] not in parent:
                        break
                    parts = parts[:-1]
            mutations.append(V8YAMLMutation.delete(parts))
            # The next unset of this batch prunes against the document as
            # this one leaves it: unsetting the last two profiles together
            # left profiles: {} (GAP-1746).
            parent = _lookup(document, parts[:-1]) if len(parts) > 1 else document
            if isinstance(parent, dict) and isinstance(parts[-1], str):
                parent.pop(parts[-1], None)
        else:
            if before is not _MISSING and _same_config_value(before, change.value):
                continue
            _check_destination_index(document, change.path, parts)
            _check_scalar_parent(document, change.path, parts, change.value)
            mutations.append(V8YAMLMutation.set(parts, change.value))
            # A later unset of this batch prunes against the document as this
            # set leaves it: 'guardrail rule enable R' sets rules.enable and
            # unsets rules.disable, and pruning against the old document
            # dropped the new enable with its parent (GAP-1893).
            _set_in_document(document, parts, change.value)
        changed.append(change.path)
    if not mutations:
        return current, []
    if not current.strip():
        current = f"config_version: {_new_document_version()}\n".encode()
    prepared = prepare_v8_yaml_write(current, _ordered_mutations(mutations), source_name=source_name, any_path=True)
    return prepared.candidate, changed


def _new_document_version() -> int:
    from defenseclaw.config import new_config_version

    return new_config_version()


def _sandbox_change(version: int, change: Change) -> Change:
    """``change`` with its sandbox key path spelled the way a document of
    ``version`` holds it (Go configwrite sandboxChangePath).

    Writers name config_version 10 paths (``sandbox.*``); a config_version 9
    document keeps them under ``openshell:``, so they are translated, and a
    path it has no place for is refused with the migrate hint. A
    config_version 10 document refuses an old ``openshell`` path with its new
    name.
    """
    if version >= sandbox_keys.CONFIG_VERSION_V10:
        renamed, ok = sandbox_keys.sandbox_key_v10(change.path)
        if not ok:
            raise ConfigWriteError(
                f"{change.path} was split into {sandbox_keys.SANDBOX_KEY} and "
                f"{sandbox_keys.SANDBOX_OPENSHELL_KEY} in config_version 10"
            )
        if renamed != change.path:
            raise ConfigWriteError(f"{change.path} was renamed {renamed} in config_version 10")
        return change
    spelled, ok = sandbox_keys.sandbox_key_v9(change.path)
    if not ok:
        raise ConfigWriteError(
            f"{change.path} needs config_version {sandbox_keys.CONFIG_VERSION_V10}; "
            "run `defenseclaw config migrate` first"
        )
    if spelled == change.path:
        return change
    return replace(change, path=spelled)


def render_document(current: bytes, document: dict[str, Any], source_name: str) -> bytes:
    """Return ``current`` edited to equal ``document``, keeping comments and
    order where the comment-preserving patcher can; anything it can not
    express is rendered whole."""
    from defenseclaw.observability.v8_yaml import V8YAMLMutation, V8YAMLMutationError, prepare_v8_yaml_write

    try:
        before = _parse_config_document(current) if current.strip() else None
    except (UnicodeDecodeError, yaml.YAMLError):
        before = None
    if isinstance(before, dict) and before:
        mutations = [
            V8YAMLMutation.set(parts, value) if value is not _MISSING else V8YAMLMutation.delete(parts)
            for parts, value in _document_changes((), before, document)
        ]
        if not mutations:
            return current
        try:
            candidate = prepare_v8_yaml_write(current, mutations, source_name=source_name, any_path=True).candidate
            if _parse_config_document(candidate) == document:
                return candidate
        except V8YAMLMutationError:
            pass
    return yaml.safe_dump(document, default_flow_style=False, sort_keys=False).encode("utf-8")


_Changes = list[tuple[tuple[str | int, ...], Any]]


def _document_changes(prefix: tuple[str | int, ...], before: Any, after: Any) -> _Changes:
    if isinstance(before, dict) and isinstance(after, dict):
        out: _Changes = []
        for key in before:
            if key not in after:
                out.append(((*prefix, key), _MISSING))
        for key, value in after.items():
            if key not in before:
                out.append(((*prefix, key), value))
            elif before[key] != value:
                out.extend(_document_changes((*prefix, key), before[key], value))
        return out
    if before == after:
        return []
    return [(prefix, after)]


def diff_documents(before_raw: bytes, after_raw: bytes) -> list[str]:
    try:
        before = _parse_config_document(before_raw)
    except (UnicodeDecodeError, yaml.YAMLError):
        before = {}
    after = _parse_config_document(after_raw)
    out = []
    for parts, _value in _document_changes((), before if isinstance(before, dict) else {}, after or {}):
        out.append(format_path(parts) or "$")
    return sorted(out)
