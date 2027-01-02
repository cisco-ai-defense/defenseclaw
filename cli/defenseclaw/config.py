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

"""Configuration loader — reads/writes ~/.defenseclaw/config.yaml.

Mirrors internal/config/config.go + defaults.go + claw.go + actions.go
so that the Go orchestrator and Python CLI share the same config file.
"""

from __future__ import annotations

import codecs
import copy
import hashlib
import json
import locale
import logging
import ntpath
import os
import platform
import re
import stat
import subprocess
import sys
import threading
import urllib.parse
from collections.abc import Callable, Mapping
from contextlib import contextmanager
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import yaml

from defenseclaw import (
    connector_paths,
    credential_provenance,
    envvars,
    legacy_connector,
    sandbox_keys,
)
from defenseclaw.config_writer import ManagedConfigWriteError

# Back-compat re-exports — internal-but-imported-by-tests helpers that
# moved to connector_paths in S4.1. Tests in cli/tests/test_config.py
# and runtime call sites in cmd_init.py still import them from
# defenseclaw.config; keeping the aliases avoids touching unrelated test
# files (and avoids breaking the public surface that other plugins
# already depend on).
#
# noqa: F401 alone is not enough — ruff's import-sort autofix (I001) will
# silently drop aliased imports that aren't referenced inside the
# module body (because UI-level "imported but unused" rules treat the
# alias as the dead name). We expose every alias as a module-level
# attribute below so the autofix can no longer prune them, and we list
# them in __all__ for explicit re-export semantics.
from defenseclaw.connector_paths import MCPServerEntry  # noqa: F401
from defenseclaw.connector_paths import (
    _dedup as _dedup,
)
from defenseclaw.connector_paths import (
    _parse_mcp_servers_dict as _parse_mcp_servers_dict,
)
from defenseclaw.connector_paths import (  # noqa: F401
    _read_mcp_servers_from_openclaw_json as _read_mcp_servers_from_file,
)
from defenseclaw.connector_paths import (  # noqa: F401
    _read_openclaw_json as _read_openclaw_config,
)
from defenseclaw.file_lock import locked_file_update  # noqa: F401 - re-exported for setup and keys
from defenseclaw.file_permissions import (
    MAX_DOTENV_BYTES,
    dotenv_key_is_process_control,
    dotenv_key_is_valid,
    namespace_hides_owner,
    read_regular_file_no_follow,
    tracked_host_owner_uid,
)
from defenseclaw.openclaw_presence import openclaw_implied_but_not_installed, openclaw_only_implied

# libyaml parses a 150 KB policy config in tens of milliseconds where the
# pure-Python SafeLoader takes 2 s, and every command parses config.yaml more
# than once (100 profiles and 2,000 assignments made each command take 7 to
# 10 s). PyYAML builds without libyaml fall back to the pure-Python loader.
YAML_LOADER = getattr(yaml, "CSafeLoader", yaml.SafeLoader)

_YAML_BOOL_TAG = "tag:yaml.org,2002:bool"


class _GatewayBooleanLoader(YAML_LOADER):  # type: ignore[misc, valid-type]
    """YAML_LOADER that reads only true/false as booleans, as the gateway does."""


_GatewayBooleanLoader.yaml_implicit_resolvers = {
    first: [(tag, regexp) for tag, regexp in resolvers if tag != _YAML_BOOL_TAG]
    for first, resolvers in YAML_LOADER.yaml_implicit_resolvers.items()
}
_GatewayBooleanLoader.add_implicit_resolver(
    _YAML_BOOL_TAG, re.compile(r"^(?:true|True|TRUE|false|False|FALSE)$"), list("tTfF")
)


def read_config_text(path: str | os.PathLike[str]) -> str:
    """Read config.yaml as text: UTF-8, a leading byte order mark dropped.

    Windows editors (Notepad "UTF-8 with BOM", PowerShell 5 Set-Content
    -Encoding UTF8) start the file with a BOM. Read with the locale
    encoding (cp1252 on Windows) it became a ``\u00ef\u00bb\u00bf`` prefix on
    the first key, so that key went missing and a save wrote the bogus key
    back, which the validator refused (GAP-0386). The gateway reads the
    file as UTF-8 and skips the mark; a file that is not UTF-8 is decoded
    with the locale encoding, as before.
    """
    with open(path, "rb") as handle:
        return decode_config_bytes(handle.read())


def decode_config_bytes(data: bytes) -> str:
    """config.yaml bytes as text, the way :func:`read_config_text` reads them."""
    data = data.removeprefix(codecs.BOM_UTF8)
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return data.decode(locale.getpreferredencoding(False))


def parse_config_yaml(text: str) -> Any:
    """Parse config.yaml text the way the gateway reads it.

    The gateway (yaml.v3, YAML 1.2 core schema) and the v8 source validator
    read only true/false as booleans. PyYAML follows YAML 1.1, where yes, no,
    on and off are booleans too, so a hand-written ``ide_inventory: off`` came
    back as False: the CLI read it as ``all`` and a save wrote back a boolean
    the v8 schema rejects. A pre-v8 document keeps the YAML 1.1 reading, the
    one the v7 upgrade converter uses; v8 and v9 read the gateway's way.
    """
    raw = yaml.load(text, Loader=_GatewayBooleanLoader)
    from defenseclaw.observability.v8_config import reject_sandbox_version_shape

    reject_sandbox_version_shape(raw)
    if not isinstance(raw, dict) or _exact_config_version(raw.get("config_version")) >= FIRST_CURRENT_CONFIG_VERSION:
        return raw
    return yaml.load(text, Loader=YAML_LOADER)


_log = logging.getLogger(__name__)
_llm_migration_warned_keys: set[tuple[str, ...]] = set()
_untrusted_managed_config_warned_paths: set[str] = set()

DATA_DIR_NAME = ".defenseclaw"
AUDIT_DB_NAME = "audit.db"
CONFIG_FILE_NAME = "config.yaml"


def _resolve_relative_gateway_device_key_file(key_file: str, data_dir: str) -> str | None:
    """Resolve one portable relative device-key path beneath an absolute data root."""

    if (
        not isinstance(key_file, str)
        or not key_file
        or "\x00" in key_file
        or not os.path.isabs(data_dir)
        or os.path.isabs(key_file)
        or key_file.startswith(("/", "\\"))
        or ntpath.splitdrive(key_file)[0]
        or ":" in key_file
    ):
        return None
    root = os.path.normpath(os.path.abspath(data_dir))
    target = os.path.normpath(os.path.abspath(os.path.join(root, key_file)))
    try:
        common = os.path.commonpath((target, root))
    except ValueError:
        return None
    if common.casefold() != root.casefold() or target.casefold() == root.casefold():
        return None
    return target


CONFIG_PATH_ENV = "DEFENSECLAW_CONFIG"
DEPLOYMENT_MODE_ENV = "DEFENSECLAW_DEPLOYMENT_MODE"
VALID_DEPLOYMENT_MODES = {
    "managed_enterprise",
    "unmanaged_byod",
    "ci_cd",
    "sandboxed",
    "server",
    "saas",
}


class ConfigVersionError(RuntimeError):
    """A bounded schema preflight could not establish a usable config version."""

    #: Process exit code when this error stops a command.
    exit_code = 1


class ManagedNotInitializedError(ConfigVersionError):
    """No per-user config on a managed device: the administrator's config rules."""

    exit_code = 3  # as a refused write on a managed device


def not_initialized_error() -> ConfigVersionError:
    """The error for a missing config.yaml. On a managed standalone device
    nothing is initialized per user, so it says the device is managed instead
    of sending the user to ``defenseclaw init``."""
    from defenseclaw.config_writer import MANAGED_NOT_INITIALIZED, machine_managed_standalone

    if machine_managed_standalone():
        return ManagedNotInitializedError(MANAGED_NOT_INITIALIZED)
    return ConfigVersionError("DefenseClaw is not initialized — run 'defenseclaw init' first.")


def first_run_hint() -> str:
    """What to tell an account that has no config.yaml: run init, except on a
    managed standalone device, where the admin config rules and there is no
    per-user setup."""
    from defenseclaw.config_writer import machine_managed_standalone

    if machine_managed_standalone():
        return "this device is managed, so DefenseClaw is configured in the admin config, not per user"
    return "run 'defenseclaw init' or 'defenseclaw quickstart'"


class ConfigSaveError(OSError):
    """An atomic config.yaml save failed before replacing the prior file."""

    def __init__(self, path: str, cause: OSError) -> None:
        super().__init__(cause.errno, cause.strerror or str(cause), path)
        self.path = path



# The newest ``config_version`` this build reads and writes. Raise it only
# together with the Go gateway's MaxSupportedConfigVersion and a migration (a
# ``CONFIG_MIGRATIONS`` step, or for config_version 10 ``defenseclaw config
# migrate``).
CURRENT_CONFIG_VERSION = 10
#: The config_version a new config.yaml (init, any first write) and an
#: upgrade write. config_version 10 only moves the sandbox keys (openshell: to
#: sandbox:); this release maps a version 9 file in memory and writes it back
#: as 9, and releases before 1.0.12 read up to 9, so their installer still
#: takes the file (a downgrade, or another version after a rollback). Only
#: ``defenseclaw config migrate`` writes 10, which a key that only version 10
#: holds needs.
NEW_CONFIG_VERSION = 9
#: The first config_version of the current schema family. A v8 or v9 file
#: still loads (the gateway maps it in memory); an upgrade moves a v8 file to
#: :data:`NEW_CONFIG_VERSION`.
FIRST_CURRENT_CONFIG_VERSION = 8


def new_config_version() -> int:
    """The config_version a new config.yaml or an upgrade writes
    (:data:`NEW_CONFIG_VERSION`, never past :data:`CURRENT_CONFIG_VERSION`)."""
    return min(NEW_CONFIG_VERSION, CURRENT_CONFIG_VERSION)


def is_current_schema(version: Any) -> bool:
    """Whether ``config_version`` is one this build loads and writes (8 to 10)."""
    return type(version) is int and FIRST_CURRENT_CONFIG_VERSION <= version <= CURRENT_CONFIG_VERSION


def source_config_version(*, path: str | None = None) -> int | None:
    """Read only ``config_version`` without loading either runtime schema.

    The 0.8.4 bridge remains a config-v7 runtime.  It uses this bounded YAML
    node inspection solely to prove that the separately verified first-v8-or-
    later target wheel can migrate the source before any installed artifact is
    changed.

    This preflight deliberately does not source ``.env``, construct legacy
    compatibility dataclasses, resolve secrets, or apply runtime defaults.
    ``None`` means the file does not exist; malformed, non-mapping, and
    unversioned documents report version ``0`` so callers fail closed.
    """

    cfg_file = path or str(config_path())
    try:
        with open(cfg_file, encoding="utf-8") as stream:
            root = yaml.compose(stream, Loader=YAML_LOADER)
    except FileNotFoundError:
        return None
    except (OSError, UnicodeError, yaml.YAMLError) as exc:
        raise ConfigVersionError(_unreadable_config_message(cfg_file, exc)) from exc
    if not isinstance(root, yaml.MappingNode):
        return 0
    version_nodes = [
        value for key, value in root.value if isinstance(key, yaml.ScalarNode) and key.value == "config_version"
    ]
    if len(version_nodes) != 1 or not isinstance(version_nodes[0], yaml.ScalarNode):
        return 0
    node = version_nodes[0]
    if node.tag == "tag:yaml.org,2002:bool":
        return 0
    return _exact_config_version(node.value)


def _foreign_owner_fix(cfg_file: str) -> tuple[str, str] | None:
    """(detail, fix) for a config.yaml another account owns, else None."""

    try:
        owner_uid = os.stat(cfg_file).st_uid
        current_uid = os.geteuid()  # type: ignore[attr-defined]
    except (AttributeError, OSError):
        return None
    if owner_uid == current_uid:
        return None
    try:
        import pwd

        owner = pwd.getpwuid(owner_uid).pw_name
        user = pwd.getpwuid(current_uid).pw_name
    except (ImportError, KeyError):
        owner, user = str(owner_uid), str(current_uid)
    return (
        f"it is owned by {owner}, not by this account (as after a sudo defenseclaw run)",
        f"Give it back to this account: sudo chown {user} {cfg_file}",
    )


def _unreadable_config_message(cfg_file: str, exc: BaseException) -> str:
    """Name the file, the problem and its position, and the next step."""

    if isinstance(exc, yaml.YAMLError):
        from defenseclaw.observability.v8_config import yaml_error_mark

        problem = str(getattr(exc, "problem", "") or "") or "malformed YAML"
        mark = yaml_error_mark(exc)
        where = f" at line {mark.line + 1}, column {mark.column + 1}" if mark is not None else ""
        detail = f"invalid YAML{where} ({problem})"
        fix = "Fix that line"
    elif isinstance(exc, UnicodeError):
        detail = "the file is not valid UTF-8 text"
    else:
        detail = getattr(exc, "strerror", None) or type(exc).__name__
    if isinstance(exc, PermissionError) and (owned := _foreign_owner_fix(cfg_file)):
        # A stray sudo defenseclaw run leaves it root-owned (GAP-0398).
        detail, fix = owned
    elif not isinstance(exc, yaml.YAMLError):
        fix = "Fix the file"
    return (
        f"Cannot read the DefenseClaw configuration {cfg_file}: {detail}. "
        f"{fix}, then check it with 'defenseclaw config validate' "
        "('defenseclaw doctor' also reports it)."
    )


_EMPTY_CONFIG_PROBE_BYTES = 64 << 10


def config_is_empty(path: str | None = None) -> bool:
    """Whether config.yaml exists but holds no settings (0 bytes, blank or comments only)."""

    cfg_file = path or str(config_path())
    try:
        with open(cfg_file, "rb") as stream:
            raw = stream.read(_EMPTY_CONFIG_PROBE_BYTES + 1)
    except OSError:
        return False
    if len(raw) > _EMPTY_CONFIG_PROBE_BYTES:
        return False
    try:
        return yaml.compose(raw) is None
    except yaml.YAMLError:
        return False


def empty_config_message(path: str | None = None) -> str:
    """An empty config.yaml is not an older config: say so and name the repair (GAP-1633)."""

    cfg_file = path or str(config_path())
    home = os.path.dirname(cfg_file) or "."
    return (
        f"{cfg_file} is empty: it holds no settings (as after a crash or a full disk). "
        "It is not an older configuration, and nothing was changed. Restore your copy of config.yaml"
        f"{_previous_config_hint(home)}, "
        "or remove the empty file and run 'defenseclaw init'."
    )


def config_damage_message(path: str | None = None) -> str:
    """The repair text for an empty config.yaml, or "" for any other file."""

    if config_is_empty(path):
        return empty_config_message(path)
    # source_config_version handles malformed YAML. A valid legacy config
    # need not end with a newline, even if DefenseClaw's writer adds one.
    return ""


def _newest_config_backup(home: str) -> tuple[str, float] | None:
    """The newest nonempty backups/config.yaml.* copy DefenseClaw wrote (GAP-2206)."""

    backups = os.path.join(home, "backups")
    newest: tuple[str, float] | None = None
    try:
        names = os.listdir(backups)
    except OSError:
        return None
    for name in names:
        if not name.startswith("config.yaml."):
            continue
        candidate = os.path.join(backups, name)
        try:
            info = os.lstat(candidate)
        except OSError:
            continue
        if not stat.S_ISREG(info.st_mode) or info.st_size == 0:
            continue
        if newest is None or info.st_mtime > newest[1]:
            newest = (candidate, info.st_mtime)
    return newest


def _hint_time(mtime: float) -> str:
    return datetime.fromtimestamp(mtime, timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


def _previous_config_hint(home: str) -> str:
    """Name the newest copy of the config DefenseClaw kept, with its date.

    That is the newest backups/config.yaml.* copy (GAP-2206) or the config
    the last version upgrade kept. previous/ is refreshed only by an upgrade
    to another version, so that copy can be much older than the config just
    lost (GAP-1786).
    """

    backup = _newest_config_backup(home)
    previous = os.path.join(home, "previous")
    kept = os.path.join(previous, "data", "config.yaml")
    try:
        mtime: float | None = os.stat(kept).st_mtime
    except OSError:
        mtime = None
    if backup is not None and (mtime is None or backup[1] >= mtime):
        hint = f" (the newest backup is {backup[0]}, from {_hint_time(backup[1])}"
        if mtime is not None:
            hint += f"; the last version upgrade kept an older copy from {_hint_time(mtime)} in {kept}"
        return hint + ")"
    if mtime is None:
        return ""
    try:
        with open(os.path.join(previous, "VERSION"), encoding="utf-8") as stream:
            version = stream.read(64).strip()
    except (OSError, UnicodeError):
        version = ""
    label = f"the DefenseClaw {version} config" if version else "the config"
    when = _hint_time(mtime)
    return (
        f" (the last version upgrade kept {label} from {when} in {kept}; "
        "it lacks every change made since then)"
    )


def newer_config_message(version: int) -> str:
    return (
        f"Configuration was written by a newer DefenseClaw (config_version {version}) — "
        "run 'defenseclaw upgrade', or 'defenseclaw rollback' to restore the previous install."
    )


def require_current_config(*, path: str | None = None, allow_missing: bool = False) -> None:
    """Fail before full config loading unless the source is the current schema."""

    version = source_config_version(path=path)
    if version is None and allow_missing:
        return
    if version is None:
        raise not_initialized_error()
    if version > CURRENT_CONFIG_VERSION:
        raise ConfigVersionError(newer_config_message(version))
    if not is_current_schema(version):
        if version == 0 and (damage := config_damage_message(path)):
            raise ConfigVersionError(damage)
        raise ConfigVersionError(
            "This configuration was written by an older DefenseClaw"
            " — run 'defenseclaw migrate' first."
        )


require_v8_config = require_current_config


LEGACY_DEPLOYMENT_MODE_ALIASES = {
    "managed": "managed_enterprise",
    "standalone": "unmanaged_byod",
    "ci": "ci_cd",
    "edge": "server",
}


def _coerce_bool(value: Any, *, default: bool = False) -> bool:
    """Robustly coerce a YAML/JSON config scalar into a real boolean.

    Plain ``bool`` values pass through unchanged. Strings are matched
    case-insensitively against well-known truthy/falsey tokens so a
    quoted ``"false"`` loaded from ``config.yaml`` resolves to ``False``
    instead of collapsing to ``True`` via Python's ``bool("false")``
    (every non-empty string is truthy). This is the security-relevant
    case for TLS skip-verify flags: ``insecure_skip_verify: "false"``
    must NOT disable certificate verification. Unknown / unparseable
    values fall back to ``default``.
    """
    if isinstance(value, bool):
        return value
    if value is None:
        return default
    if isinstance(value, int | float):
        return value != 0
    if isinstance(value, str):
        token = value.strip().lower()
        if token in ("1", "true", "yes", "on"):
            return True
        if token in ("0", "false", "no", "off", ""):
            return False
        return default
    return default


def _as_int(value: Any, default: int) -> int:
    """Coerce a config scalar without letting malformed YAML brick the CLI."""

    if isinstance(value, bool):
        return default
    try:
        return int(value)
    except (TypeError, ValueError, OverflowError):
        return default


def _home() -> Path:
    return Path.home()


def default_data_path() -> Path:
    """Return the DefenseClaw data directory.

    When running under ``sudo``, checks the invoking user's home first
    so that ``sudo defenseclaw sandbox init`` finds the config created
    by the unprivileged user.  Falls back to the current user's home.
    """
    env_override = os.environ.get("DEFENSECLAW_HOME")
    if env_override:
        return Path(env_override)

    sudo_user = os.environ.get("SUDO_USER")
    if sudo_user and os.getuid() == 0:
        try:
            import pwd

            pw = pwd.getpwnam(sudo_user)
            candidate = Path(pw.pw_dir) / DATA_DIR_NAME
            if (candidate / CONFIG_FILE_NAME).is_file():
                return candidate
        except KeyError:
            pass

    return _home() / DATA_DIR_NAME


def config_path() -> Path:
    override = os.environ.get(CONFIG_PATH_ENV)
    if override:
        return Path(override)
    return Path(default_data_path()) / CONFIG_FILE_NAME


def config_path_for_data_dir(data_dir: str | os.PathLike[str] | None = None) -> Path:
    """Return the active config path for a caller-scoped data directory.

    ``defenseclaw config set data_dir`` leaves config.yaml in the install home
    (``~/.defenseclaw``), so a data_dir without its own config.yaml is run by
    the account config that names it (:func:`gateway_home_for_data_dir`).
    """
    if os.environ.get(CONFIG_PATH_ENV):
        return config_path()
    if data_dir:
        return Path(os.path.join(gateway_home_for_data_dir(data_dir), CONFIG_FILE_NAME))
    return config_path()


GATEWAY_PID_FILE_NAME = "gateway.pid"

# (path, st_dev, st_ino, st_size, st_mtime_ns) -> (configured data_dir, managed mode).
_home_config_cache: dict[tuple[str, str, int, int, int, int], tuple[str | None, bool]] = {}


def gateway_home_for_data_dir(data_dir: str | os.PathLike[str]) -> str:
    """The folder that holds the account config.yaml and gateway.pid for ``data_dir``.

    The gateway reads config.yaml and keeps its PID records in the install
    home (``DEFENSECLAW_HOME``, else ``~/.defenseclaw``), and keeps its stores,
    hooks and connector state under the data_dir that config names. While the
    two are one folder this is ``data_dir``. After ``defenseclaw config set
    data_dir`` they differ: joining config.yaml to the data folder made every
    config write create a second config.yaml there, without the account ports
    (rel-1-0-6 GAP-0232), and setup read the default API port and found no
    gateway.pid, so it rolled the connector back while the gateway served
    (GAP-0230). The Go hook runtime had the same gap (GAP-0224). The active
    config's data_dir binding selects the PID-record home even if a moved
    store still has an older config.yaml. An explicit per-user config path can
    be outside the install home; its PID record remains under
    ``DEFENSECLAW_HOME`` (or the default home). Unrelated stores and managed
    runtimes keep their own PID home.
    """
    own = os.fspath(data_dir)
    try:
        home, configured, managed = _install_home_binding()
    except (OSError, KeyError, NotImplementedError):
        return own
    if managed:
        return own
    if configured and _same_folder(configured, own):
        return home
    return own


def _install_home_binding() -> tuple[str, str | None, bool]:
    """The install home, the store its active config binds, and whether it is managed."""
    home = os.fspath(default_data_path())
    active_config = os.environ.get(CONFIG_PATH_ENV) or os.path.join(home, CONFIG_FILE_NAME)
    if not os.path.isabs(active_config):
        # The gateway starts in the install home, so it reads a relative
        # config path from there, whatever folder this process runs in.
        active_config = os.path.join(home, active_config)
    configured, managed = _home_config_binding(active_config, home)
    return home, configured, managed or _is_managed_enterprise_mode(os.environ.get(DEPLOYMENT_MODE_ENV))


def configured_store_dir() -> str:
    """The data_dir the active config.yaml names when it is a folder other than the install home, else "".

    ``defenseclaw config set data_dir`` moves the stores, hooks and connector
    records (hook scripts, setup receipts, rollback markers) to that folder,
    while config.yaml, gateway.pid and the Python environment stay in the
    install home. A caller that reads or tears down connector records must
    use this folder: the install home holds none of them, so the hook
    commands it computes there are not the ones Setup wrote (GAP-0874). A
    managed runtime keeps its own folder, so it returns "".
    """
    try:
        home, configured, managed = _install_home_binding()
    except (OSError, KeyError, NotImplementedError):
        return ""
    if managed or not configured or _same_folder(configured, home):
        return ""
    return configured


STORE_HISTORY_FILE = "previous-data-dirs.json"
_STORE_HISTORY_MAX_FOLDERS = 16
# Room for the newest _STORE_HISTORY_MAX_FOLDERS folders at the longest path a platform allows, each
# spelled twice (the folder list and the backup digests); remember_previous_store keeps the file within it.
_STORE_HISTORY_MAX_BYTES = 256 * 1024


def _store_history_path() -> str:
    return os.path.join(os.fspath(default_data_path()), STORE_HISTORY_FILE)


def _account_private_regular_file(path: str, info: os.stat_result) -> bool:
    """Whether *path* is a regular file only this account can read or change."""
    if not stat.S_ISREG(info.st_mode):
        return False
    if os.name == "nt":
        from defenseclaw.file_permissions import windows_guard_private_file_error

        return windows_guard_private_file_error(path) is None
    return info.st_uid == os.geteuid() and not info.st_mode & 0o077


def _store_history_document() -> dict:
    """The parsed list in the install home, or {} when it is absent, unsafe, oversized or malformed."""
    path = _store_history_path()
    try:
        if _install_home_binding()[2]:
            return {}  # a managed runtime keeps its own folder
        info = os.lstat(path)
        if not _account_private_regular_file(path, info):
            return {}
        document = json.loads(
            read_regular_file_no_follow(path, max_bytes=_STORE_HISTORY_MAX_BYTES, expected_stat=info)
        )
    except (OSError, ValueError, NotImplementedError):
        return {}
    return document if isinstance(document, dict) else {}


def previous_store_dirs() -> tuple[str, ...]:
    """The folders ``config set data_dir`` moved the stores away from, oldest first.

    A move carries the connector records and seals and leaves every other
    record Setup wrote (ACP ownership records, probe and created-folder
    records, the OpenClaw backup index, removed-connector state) in the
    folder it was written in. The install home keeps this list so uninstall
    can look in each of those folders, not only in the current one and the
    install home (GAP-0874). The list only says where to look: every reader
    still proves ownership of each record it finds. A list that is a link,
    open to other accounts, oversized or malformed names nothing, and so does a
    managed runtime.
    """
    folders = _store_history_document().get("folders")
    if not isinstance(folders, list):
        return ()
    found: dict[str, None] = {}
    for folder in folders[:_STORE_HISTORY_MAX_FOLDERS]:
        if isinstance(folder, str) and os.path.isabs(folder) and os.path.isdir(folder) and not os.path.islink(folder):
            found[folder] = None
    return tuple(found)


def previous_store_backup_digests() -> dict[str, dict[str, str]]:
    """Per earlier folder, the sha256 of each top-level backup record the move left in it.

    The move records the digest of the bytes it copied out of the folder it
    leaves. A record that still has that digest is the copy the move left; one
    that differs was changed afterwards by the account, and uninstall keeps it.
    """
    raw = _store_history_document().get("backups")
    found: dict[str, dict[str, str]] = {}
    if not isinstance(raw, dict):
        return found
    for folder, names in raw.items():
        if not isinstance(folder, str) or not isinstance(names, dict):
            continue
        digests = {
            name: digest for name, digest in names.items()
            if isinstance(name, str) and isinstance(digest, str) and re.fullmatch(r"[0-9a-f]{64}", digest)
        }
        if digests:
            found[folder] = digests
    return found


def remember_previous_store(old_dir: str, backup_digests: Mapping[str, str] | None = None) -> list[str]:
    """Add the folder a data_dir move leaves behind to the list in the install home; return warning notes.

    The install home is always searched, so it is never listed (its backup
    digests are kept all the same). The newest ``_STORE_HISTORY_MAX_FOLDERS``
    folders are kept. *backup_digests* maps the top-level backup records in
    *old_dir* to their sha256 at the time of the move.
    """
    if _is_admin_process() or not old_dir or not os.path.isabs(old_dir):
        return []
    try:
        home = os.fspath(default_data_path())
        if not os.path.isdir(old_dir) or (_same_folder(old_dir, home) and not backup_digests):
            return []
        from defenseclaw.file_permissions import atomic_write_private_bytes

        # Folders that no longer exist are dropped; an unreadable list starts again.
        kept = [folder for folder in previous_store_dirs() if not _same_folder(folder, old_dir)]
        if not _same_folder(old_dir, home):
            kept.append(old_dir)
        kept = kept[-_STORE_HISTORY_MAX_FOLDERS:]
        digests = {
            folder: names for folder, names in previous_store_backup_digests().items()
            if not _same_folder(folder, old_dir) and (folder in kept or _same_folder(folder, home))
        }
        if backup_digests:
            digests[old_dir] = dict(backup_digests)
        # The reader refuses a list over _STORE_HISTORY_MAX_BYTES and then names no folder at all, so the
        # writer keeps the file within it: the oldest folder goes first, and each is reported.
        notes: list[str] = []
        while True:
            document: dict[str, Any] = {"folders": kept}
            if digests:
                document["backups"] = digests
            body = json.dumps(document, indent=2).encode() + b"\n"
            if len(body) <= _STORE_HISTORY_MAX_BYTES:
                break
            if len(kept) < 2:
                raise ValueError("the list would be larger than uninstall reads")
            dropped = kept.pop(0)
            digests.pop(dropped, None)
            notes.append(
                f"warning: the data_dir list is full, so uninstall no longer searches {dropped}; "
                "its setup records stay there until you remove them"
            )
        atomic_write_private_bytes(_store_history_path(), body, protect_parent=False)
    except (OSError, ValueError, NotImplementedError) as exc:
        return [
            f"warning: the old data_dir {old_dir} could not be added to the list uninstall searches ({exc}); "
            "its setup records stay there until you remove them"
        ]
    return notes


def install_home_for_bound_store(store: str | os.PathLike[str]) -> str:
    """The PID-record home of a store the install-home config itself names.

    ``store`` came from reading that config's ``data_dir`` the way the gateway
    does, so the config binds it by construction: the PID record is in the
    install home. Asking :func:`gateway_home_for_data_dir` again would compare
    the store with a second reading of the same text, which can differ (a
    ``~/`` data_dir), and then name the store as the home (GAP-0711, GAP-0713).
    A managed runtime keeps its own PID home.
    """
    try:
        home, _configured, managed = _install_home_binding()
    except (OSError, KeyError, NotImplementedError):
        return os.fspath(store)
    return os.fspath(store) if managed else home


def gateway_pid_path(data_dir: str | os.PathLike[str]) -> str:
    """Path of the gateway's PID record for the install that uses ``data_dir``."""
    return os.path.join(gateway_home_for_data_dir(data_dir), GATEWAY_PID_FILE_NAME)


def _home_config_binding(path: str, home: str) -> tuple[str | None, bool]:
    """Return the config's resolved store and whether it declares managed mode.

    The gateway starts in the install home ``home``, so it makes a relative
    data_dir absolute from there, not from the folder of the config or the one
    this process runs in.
    """
    try:
        st = os.stat(path)
    except OSError:
        return None, False
    key = (path, home, st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns)
    if key in _home_config_cache:
        return _home_config_cache[key]
    resolved: str | None = None
    managed = False
    try:
        raw = parse_config_yaml(read_config_text(path))
    except (OSError, UnicodeError, yaml.YAMLError):
        raw = None
    if isinstance(raw, dict):
        managed = _is_managed_enterprise_mode(str(raw.get("deployment_mode") or ""))
        configured = raw.get("data_dir")
        if isinstance(configured, str) and configured.strip():
            resolved = clean_data_dir(configured, home)
    if len(_home_config_cache) > 32:
        _home_config_cache.clear()
    _home_config_cache[key] = (resolved, managed)
    return resolved, managed


def clean_data_dir(configured: str, home: str) -> str:
    """The one spelling of the data_dir *configured* names: ``~/`` expanded, absolute from *home*, ``.``/``..`` folded.

    The gateway, every record, approval and seal use this spelling, so a value
    typed with a ``..`` after a link (``~/lnk/../state``) must not reach the
    file system as typed: the system would resolve the link first and name
    another folder than the one the gateway and the records use (GAP-0939).
    """
    return os.path.abspath(os.path.join(home, _expand_store_home(configured.strip())))


def _same_folder(a: str, b: str) -> bool:
    def norm(value: str) -> str:
        return os.path.normcase(os.path.realpath(_expand_store_home(value.strip())))

    try:
        return norm(a) == norm(b)
    except (OSError, ValueError):
        return False


def _expand(p: str) -> str:
    if p.startswith("~/"):
        return str(_home() / p[2:])
    return p


def _expand_home_policy_dir(doc: dict[str, Any]) -> str:
    """Write a ``~/`` policy_dir as the folder it names; returns the new value
    ("" when unchanged). The gateway reads policy_dir as written, so
    ``~/team-policies`` named no folder and it refused every policy reload
    with "read rego directory" (GAP-1033)."""
    raw = doc.get("policy_dir")
    if not isinstance(raw, str) or not raw.strip().startswith("~/"):
        return ""
    doc["policy_dir"] = _expand(raw.strip())
    return doc["policy_dir"]


# ---------------------------------------------------------------------------
# Environment detection (mirrors config.DetectEnvironment)
# ---------------------------------------------------------------------------


def detect_environment() -> str:
    system = platform.system()
    if system == "Windows":
        return "windows"
    if system == "Darwin":
        return "macos"
    if Path("/etc/dgx-release").exists():
        return "dgx-spark"
    try:
        out = subprocess.check_output(
            ["nvidia-smi", "-L"],
            stderr=subprocess.DEVNULL,
            text=True,
        )
        if "DGX" in out:
            return "dgx-spark"
    except (OSError, subprocess.CalledProcessError):
        # No nvidia-smi on PATH, or a PATH folder this account cannot read
        # (PermissionError): the same answer, a plain Linux host (GAP-0049).
        pass
    return "linux"


def _validate_deployment_mode(mode: str) -> str:
    mode = (mode or "").strip()
    if not mode:
        return ""
    mode = LEGACY_DEPLOYMENT_MODE_ALIASES.get(mode, mode)
    if mode not in VALID_DEPLOYMENT_MODES:
        raise ValueError(
            f"config: deployment_mode={mode!r} is invalid "
            "(allowed: managed_enterprise, unmanaged_byod, "
            "ci_cd, sandboxed, server, saas)"
        )
    return mode


def _is_admin_process() -> bool:
    if hasattr(os, "geteuid"):
        return os.geteuid() == 0
    if os.name == "nt":
        try:
            import ctypes

            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            return False
    return False


def _is_managed_enterprise_doc(data: dict[str, Any] | None) -> bool:
    if not isinstance(data, dict):
        return False
    try:
        return _validate_deployment_mode(str(data.get("deployment_mode", "") or "")) == "managed_enterprise"
    except ValueError:
        return False


def _is_managed_enterprise_mode(value: str | None) -> bool:
    try:
        return _validate_deployment_mode(str(value or "")) == "managed_enterprise"
    except ValueError:
        return False


_DEPLOYMENT_PIN_ENVS = (DEPLOYMENT_MODE_ENV, "DEFENSECLAW_ENTERPRISE_PROFILE")
_DECLARES_MANAGED = re.compile(r"""(?m)^deployment_mode:\s*["']?managed_enterprise""")
_ignored_deployment_pins: list[str] = []


def ignore_unmanaged_deployment_pins() -> list[str]:
    """Drop the machine-wide deployment pins from this process's environment
    when it loads a per-user config.

    A managed service always loads a machine-owned config, never one under a
    user's home, so a pin seen here is a stray export. Left in place it made
    ``config set`` refuse as a managed device (or, with an invalid mode such as
    ``oss``, broke validate and doctor); a per-user config that itself declares
    managed_enterprise keeps its pins. Mirrors Go ``managed.IgnoreUnmanagedPins``.
    Returns the names dropped, never the values (GAP-0091).
    """
    names = [name for name in _DEPLOYMENT_PIN_ENVS if os.environ.get(name, "").strip()]
    if not names:
        return []
    try:
        path = config_path().resolve()
        path.relative_to(_home().resolve())
        with open(path, encoding="utf-8", errors="replace") as handle:
            declares_managed = bool(_DECLARES_MANAGED.search(handle.read(1 << 20)))
    except FileNotFoundError:
        declares_managed = False
    except (OSError, RuntimeError, ValueError):  # no home, or a config outside it
        return []
    if declares_managed:
        return []
    for name in names:
        os.environ.pop(name, None)
    _ignored_deployment_pins.extend(name for name in names if name not in _ignored_deployment_pins)
    return names


def ignored_deployment_pins() -> list[str]:
    """Names of the deployment pins this process dropped at startup."""
    return list(_ignored_deployment_pins)


class ManagedStandaloneWriteError(ManagedConfigWriteError, PermissionError):
    """The writer's managed refusal of a standalone managed config change,
    also a PermissionError for the callers that report a refused save as one."""


def _assert_config_write_allowed(path: str, data: dict[str, Any] | None = None, actor: str | None = None) -> None:
    """Refuse a write the managed gate refuses.

    A standalone managed document or host takes changes only from the
    lifecycle and migrations, whoever runs the process (Go
    ``configwrite.managedRefuses``). The Secure Client profile keeps its
    administrator check.
    """
    from defenseclaw import config_writer

    document = data if _is_managed_enterprise_doc(data) else None
    if document is None:
        try:
            existing = _load_existing_config_yaml(path)
        except Exception:
            existing = None
        if _is_managed_enterprise_doc(existing):
            document = existing
    managed = document is not None or _is_managed_enterprise_mode(os.environ.get(DEPLOYMENT_MODE_ENV))
    if not managed and not config_writer.machine_managed_standalone():
        return
    if not config_writer.secure_client_document(document if document is not None else (data or {})):
        if actor in (config_writer.ACTOR_LIFECYCLE, config_writer.ACTOR_MIGRATION):
            return
        raise ManagedStandaloneWriteError(config_writer.MANAGED_REFUSAL)
    if not _is_admin_process():
        raise PermissionError(
            "managed_enterprise config changes require operating-system "
            "administrator privileges; use the enterprise managed config path "
            "or rerun this command with admin elevation"
        )


def _managed_config_trust_problem(path: str) -> str | None:
    """Return why a managed config path would fail the Unix gateway trust check.

    This is diagnostic only: the Go gateway remains the enforcement boundary.
    Keep the Unix checks aligned with ``internal/managed/trust_unix.go`` so the
    Python CLI does not report a managed posture from a config the gateway will
    refuse to load. Windows uses ACL-based trust validation in the gateway and
    is intentionally not approximated with POSIX metadata here.
    """
    if os.name == "nt":
        return None

    current = os.path.abspath(path)
    is_config = True
    while True:
        try:
            info = os.lstat(current)
        except OSError as exc:
            return f"{current}: cannot inspect path metadata: {exc}"

        mode = info.st_mode
        if stat.S_ISLNK(mode):
            return f"{current}: symlinks are not allowed in managed config paths"
        if is_config:
            if not stat.S_ISREG(mode):
                return f"{current}: expected a regular managed config file"
        elif not stat.S_ISDIR(mode):
            return f"{current}: expected a directory in the managed config path"
        if stat.S_IMODE(mode) & 0o022:
            return f"{current}: group/other writable permissions {stat.S_IMODE(mode):04o} are not trusted"

        acl_problem = _macos_write_acl_problem(current)
        if acl_problem is not None:
            return acl_problem

        owner_uid = tracked_host_owner_uid(current, info) if hasattr(info, "st_uid") else None
        if owner_uid is None:
            return f"{current}: cannot inspect path owner"
        if owner_uid == -1 and namespace_hides_owner(info):
            # Unknown, not another account: a sandbox hides it (GAP-1395).
            return (
                f"{current}: its owner cannot be checked inside this sandbox (a user namespace hides it); "
                "run the command outside the sandbox"
            )
        if owner_uid != 0:
            return f"{current}: owner uid {owner_uid} is not trusted; expected root/admin uid 0"

        parent = os.path.dirname(current)
        if parent == current:
            return None
        current = parent
        is_config = False


def _macos_write_acl_problem(path: str) -> str | None:
    """Return a fail-closed diagnostic for write-capable macOS ACL entries."""
    if platform.system() != "Darwin":
        return None
    try:
        proc = subprocess.run(
            ["/bin/ls", "-lde", "--", path],
            check=False,
            capture_output=True,
            text=True,
            env={"LANG": "C", "LC_ALL": "C"},
        )
    except OSError as exc:
        return f"{path}: cannot inspect macOS ACL: {exc}"
    if proc.returncode != 0:
        detail = proc.stderr.strip() or f"exit {proc.returncode}"
        return f"{path}: cannot inspect macOS ACL: {detail}"

    write_permissions = {
        "write",
        "add_file",
        "append",
        "add_subdirectory",
        "delete",
        "delete_child",
        "writeattr",
        "writeextattr",
        "writesecurity",
        "chown",
    }
    for line in proc.stdout.splitlines():
        normalized = line.strip().lower()
        prefix, separator, _ = normalized.partition(":")
        if not separator or not prefix.isdigit() or " allow " not in normalized:
            continue
        permissions = normalized.split(" allow ", 1)[1].split(None, 1)
        if not permissions:
            return f"{path}: cannot parse macOS allow ACL"
        if write_permissions.intersection(permissions[0].split(",")):
            return f"{path}: write-capable macOS ACL entry is not trusted"
    return None


def _warn_untrusted_managed_config(path: str, data: dict[str, Any]) -> None:
    """Warn once when CLI state came from a gateway-untrusted managed config."""
    if not _is_managed_enterprise_doc(data):
        return
    normalized = os.path.abspath(path)
    if normalized in _untrusted_managed_config_warned_paths:
        return
    problem = _managed_config_trust_problem(normalized)
    if problem is None:
        return
    _untrusted_managed_config_warned_paths.add(normalized)
    print(
        "warning: managed_enterprise config trust check failed: "
        f"{problem}. The gateway will reject this config; CLI-reported state is "
        "not authoritative. Provision it with the macOS enterprise installer "
        "or another administrator-owned deployment mechanism.",
        file=sys.stderr,
    )


_openclaw_bin_cache: str | None = None


OPENCLAW_CONFIG_REPAIR_HINT = (
    "OpenClaw rejected a setting in its openclaw.json; if you did not write that setting "
    "after upgrading OpenClaw, run `openclaw doctor --fix` to repair it "
    "(DefenseClaw does not rewrite OpenClaw's own settings)"
)


def openclaw_config_repair_hint(*outputs: str | None) -> str:
    """The repair to name when an openclaw command refused its own config.

    OpenClaw 2026.11 rejects an openclaw.json written by an older release
    ("Unrecognized key") and says to run ``openclaw doctor --fix``. DefenseClaw
    repeats that repair where it shows such an error, and never edits the file.
    Empty when the output is not that refusal, or when the refused key is one
    DefenseClaw writes itself (the plugin entry, ``approvals.plugin``): an older
    OpenClaw rejects those, and ``doctor --fix`` would strip DefenseClaw's own
    wiring (GAP-0110).
    """
    text = " ".join(o or "" for o in outputs).lower()
    if "unrecognized key" not in text:
        return ""
    if "plugins.entries" in text or "approvals" in text or "defenseclaw" in text:
        return ""
    return OPENCLAW_CONFIG_REPAIR_HINT


def openclaw_bin() -> str:
    """Return the absolute path to the ``openclaw`` binary.

    Resolves via ``shutil.which`` first, then checks common npm install
    locations.  Falls back to the bare name ``"openclaw"`` if it cannot
    be found (letting the caller's subprocess raise a clear error).
    """
    global _openclaw_bin_cache
    if _openclaw_bin_cache is None:
        import shutil

        found = shutil.which("openclaw")
        if not found:
            from pathlib import Path

            candidates = [
                Path.home() / ".npm-global" / "bin" / "openclaw",
                Path("/usr/local/bin/openclaw"),
                Path.home() / ".local" / "bin" / "openclaw",
            ]
            for c in candidates:
                if c.is_file():
                    found = str(c)
                    break
        _openclaw_bin_cache = found or "openclaw"
    return _openclaw_bin_cache


# ---------------------------------------------------------------------------
# Dataclasses — same YAML keys as Go structs
# ---------------------------------------------------------------------------

# MCPServerEntry now lives in defenseclaw.connector_paths so any caller
# that imported it from defenseclaw.config keeps working — see the
# `from defenseclaw.connector_paths import MCPServerEntry` re-export
# at the top of this module. Keeping the dataclass next to the
# connector-aware MCP readers means there's exactly one schema across
# the four supported agent frameworks.


@dataclass
class ClawConfig:
    mode: str = "openclaw"
    home_dir: str = "~/.openclaw"
    config_file: str = "~/.openclaw/openclaw.json"
    workspace_dir: str = ""


@dataclass
class ACPBinding:
    enabled: bool = False
    profile: str = ""


@dataclass
class ACPProfile:
    mode: str = ""
    fail_mode: str = ""
    allowed_clients: list[str] = field(default_factory=list)
    allowed_agents: list[str] = field(default_factory=list)
    denied_methods: list[str] = field(default_factory=list)


@dataclass
class ACPConfig:
    """Local ACP guard configuration; executable argv and secrets are excluded."""

    enabled: bool = False
    mode: str = "observe"
    default_profile: str = "default"
    clients: dict[str, ACPBinding] = field(default_factory=dict)
    agents: dict[str, ACPBinding] = field(default_factory=dict)
    # Per-pair policy keyed "<client>/<agent>". Mirrors ACPConfig.Bindings in
    # internal/config/config.go: a present entry decides the profile for that
    # pair alone, so one editor can run one agent in action mode while another
    # stays in observe. Absent, the clients/agents pins decide it as before.
    bindings: dict[str, ACPBinding] = field(default_factory=dict)
    profiles: dict[str, ACPProfile] = field(default_factory=dict)

    def binding_key(self, client: str, agent: str) -> str:
        return f"{client.strip().lower()}/{agent.strip().lower()}"

    def profile_for_pair(self, client: str, agent: str) -> str:
        """Most specific wins: pair, then agent pin, then client pin, then default."""

        pair = self.bindings.get(self.binding_key(client, agent))
        if pair is not None and pair.profile.strip():
            return pair.profile.strip()
        agent_binding = self.agents.get(agent)
        if agent_binding is not None and agent_binding.profile.strip():
            return agent_binding.profile.strip()
        client_binding = self.clients.get(client)
        if client_binding is not None and client_binding.profile.strip():
            return client_binding.profile.strip()
        return self.default_profile.strip()


# Canonical LLM environment variables. Mirrors internal/config/config.go.
#
# DEFENSECLAW_LLM_KEY is THE single env var users set to supply a shared
# API key across the guardrail upstream, LLM judge, MCP scanner, skill
# scanner, and plugin scanner. Per-component `llm:` blocks can override
# the key with a different env var, but the default is this one.
#
# DEFENSECLAW_LLM_MODEL is the env-based default for llm.model when
# config.yaml doesn't pin one (e.g. first-run after ``defenseclaw
# setup``).
DEFENSECLAW_LLM_KEY_ENV = "DEFENSECLAW_LLM_KEY"
DEFENSECLAW_LLM_MODEL_ENV = "DEFENSECLAW_LLM_MODEL"

_DEFAULT_LLM_TIMEOUT = 30
_DEFAULT_LLM_MAX_RETRIES = 2

# Amazon Bedrock model ids and cross-region inference profile ids:
# "<vendor>.<model>" or "<geo>.<vendor>.<model>" ("us.anthropic.claude-haiku-
# 4-5-20251001-v1:0", "us.openai.gpt-5.6-luna", "amazon.nova-pro-v1:0"). Ids
# of the other providers never start with a vendor name and a dot. Mirrors
# bedrockModelIDPattern in internal/config/config.go.
BEDROCK_MODEL_ID_RE = re.compile(
    r"^(?:(?:us|eu|apac|jp|au|ca|global|us-gov)\.)?"
    r"(?:anthropic|amazon|meta|mistral|cohere|ai21|openai|deepseek|qwen|writer|twelvelabs|stability|luma|google|nvidia|minimax|moonshot|moonshotai)"
    r"\.[a-z0-9]"
)


def is_bedrock_model_id(model: str) -> bool:
    """Whether ``model``, written without a provider prefix, is a Bedrock id.

    An unprefixed Bedrock id then resolves to the bedrock provider for the
    scanners and for key injection, as the gateway does (GAP-2640).
    """
    return bool(BEDROCK_MODEL_ID_RE.match((model or "").strip().lower()))

# Recognized "provider/" prefixes understood by both the Go gateway
# (Bifrost routes by the provider prefix) and by the Python scanners
# (LiteLLM accepts the same "provider/model" shape).
_OPENAI_COMPATIBLE_PROVIDERS = frozenset({"openai-compatible", "custom-openai"})

# Keep in lockstep with recognizedLLMProviders in internal/config/config.go.
_RECOGNIZED_LLM_PROVIDERS = _OPENAI_COMPATIBLE_PROVIDERS | frozenset(
    {
        "openai",
        "anthropic",
        "azure",
        "gemini",
        "gemini-openai",
        "vertex_ai",
        "bedrock",
        "groq",
        "mistral",
        "cohere",
        "ollama",
        "vllm",
        "deepseek",
        "xai",
        "fireworks_ai",
        "perplexity",
        "huggingface",
        "replicate",
        "openrouter",
        "together_ai",
        "cerebras",
        "lm_studio",
        "lmstudio",
        "local",
    }
)

_LOCAL_LLM_PROVIDERS = frozenset({"ollama", "vllm", "lm_studio", "lmstudio", "local"})

# Providers that speak the OpenAI chat-completions route (<base>/v1/chat/completions).
# Keep in step with openAIStyleLLMProviders in internal/config/config.go.
_OPENAI_STYLE_LLM_PROVIDERS = (
    frozenset({"openai", "vllm", "lm_studio", "lmstudio", "local"}) | _OPENAI_COMPATIBLE_PROVIDERS
)

_warned_llm_prefixes: set[tuple[str, str]] = set()


def _maybe_warn_unknown_provider(prefix: str, component_path: str, instance_name: str = "") -> None:
    if not prefix or prefix in _RECOGNIZED_LLM_PROVIDERS:
        return
    # ``provider: custom`` with a bound instance routes through its
    # llm_providers.custom entry, so it is not an unknown prefix (GAP-2234).
    # Without an instance it still warns: nothing tells the gateway where to go.
    if prefix == "custom" and (instance_name or "").strip():
        return
    component_path = component_path or "llm"
    key = (component_path, prefix)
    if key in _warned_llm_prefixes:
        return
    _warned_llm_prefixes.add(key)
    _log.warning(
        "config: unknown LLM provider prefix %r for %s — expected one of "
        "openai/openai-compatible/custom-openai/anthropic/azure/gemini/gemini-openai/vertex_ai/bedrock/"
        "groq/mistral/cohere/ollama/vllm/deepseek/xai/fireworks_ai/"
        "perplexity/huggingface/replicate/openrouter/together_ai/cerebras/"
        "lm_studio/local. Gateway (Bifrost) and scanners (LiteLLM) may "
        "disagree on how to route this model",
        prefix,
        component_path,
    )


# --- Provider-typed config blocks ---------------------------------------
#
# Bedrock / Vertex / Azure each carry provider-specific configuration
# the generic ``LLMConfig`` cannot express (region, auth mode, project
# id, endpoint, api version, deployment aliases). Modelling them as
# small typed dataclasses keeps the YAML self-describing and lets
# ``Config.resolve_llm`` surface a single object that downstream callers
# (gateway provider builder, doctor, credentials registry) can inspect
# without sniffing magic env vars.
#
# All sub-blocks are optional — omitting them keeps the legacy "set
# region via AWS_REGION env var" path working unchanged.


@dataclass
class BedrockKeyConfig:
    """Bedrock-specific configuration. Mirrors the Go-side BedrockKeyConfig."""

    region: str = ""
    # auth_mode is one of:
    #   * "api_key"        — single ABSK... bearer token (default, simplest)
    #   * "iam_credentials" — explicit access + secret (+ optional session)
    #   * "profile"         — read from ~/.aws/credentials
    #   * "instance_role"   — no credentials, region from IMDS (EC2/ECS/EKS)
    auth_mode: str = "api_key"
    access_key_env: str = ""
    secret_key_env: str = ""
    session_token_env: str = ""
    profile_name: str = ""
    # Inference profile prefix hints (e.g. "us." / "eu." / "apac.") —
    # purely informational; the model string already carries the prefix.
    inference_profile: str = ""
    # Maps a friendly model alias (the value the operator types in
    # ``llm.model``) to the full Bedrock inference-profile model id.
    # Parity with :attr:`AzureKeyConfig.deployment_aliases`; lets
    # operators say ``--model sonnet-4`` instead of pasting the full
    # ``us.anthropic.claude-sonnet-4-6`` every time.
    deployment_aliases: dict[str, str] = field(default_factory=dict)


@dataclass
class VertexKeyConfig:
    """Vertex / Google Cloud LLM configuration."""

    project_id: str = ""
    region: str = ""
    # auth_mode is one of:
    #   * "service_account" — path to JSON key file via env var
    #   * "adc"             — application default credentials
    auth_mode: str = "service_account"
    service_account_json_env: str = "GOOGLE_APPLICATION_CREDENTIALS"


@dataclass
class AzureKeyConfig:
    """Azure OpenAI configuration."""

    endpoint: str = ""
    api_version: str = "2024-10-21"
    # auth_mode is one of:
    #   * "api_key"  — bearer key from the Azure portal
    #   * "entra_id" — managed identity / service principal (Bifrost handles)
    auth_mode: str = "api_key"
    # Maps a friendly model name (the value the operator types in
    # ``llm.model``) to the on-disk Azure deployment name. Required
    # because Azure deployments are named per-tenant and almost never
    # match the upstream model id.
    deployment_aliases: dict[str, str] = field(default_factory=dict)


@dataclass
class LLMTLSConfig:
    """TLS overrides for self-hosted / on-prem custom-provider instances.

    Mutually exclusive: setting both ``ca_cert_pem`` and
    ``insecure_skip_verify`` is rejected by the validator. Used when an
    operator points at an internal LLM endpoint behind a self-signed
    or private-CA-issued certificate.
    """

    ca_cert_pem: str = ""
    insecure_skip_verify: bool = False


@dataclass
class LLMConfig:
    """Unified LLM configuration block.

    Mirrors internal/config/config.go::LLMConfig. Used both at the top
    level (``config.llm``) and as a per-component override under
    ``scanners.*``, ``guardrail``, and ``guardrail.judge``. The resolver
    ``Config.resolve_llm(path)`` merges the top-level defaults with the
    per-component override and returns the effective settings.

    Model string convention:

    * Use ``"provider/model-id"`` — e.g. ``"openai/gpt-4o"``,
      ``"anthropic/claude-3-5-sonnet-20241022"``,
      ``"ollama/llama3.1"``, ``"azure/<deployment-name>"``,
      ``"bedrock/anthropic.claude-3-5-sonnet-20240620-v1:0"``.
    * The prefix is shared by the Go gateway (Bifrost routes by the
      ``provider/`` prefix) AND by the Python scanners (LiteLLM accepts
      the same ``provider/model`` shape). A bare model id (no slash) is
      allowed but emits an unknown-prefix warning.

    ``api_key`` vs ``api_key_env``: prefer ``api_key_env`` so the secret
    stays out of ``config.yaml``. An empty ``api_key_env`` falls back to
    ``DEFENSECLAW_LLM_KEY`` — the canonical env var for the whole
    product. Local providers (``ollama/``, ``vllm/``, ``lm_studio/``)
    don't need a key; an empty resolved value is allowed.

    ``instance_name`` selects a named entry from
    ``~/.defenseclaw/custom-providers.json``. When set, the resolver
    folds in the overlay's ``base_url``, ``tls``, and provider-typed
    sub-block (bedrock/vertex/azure) before returning the effective
    config. Only ``model`` then needs to be set on the role itself.
    """

    model: str = ""
    provider: str = ""
    api_key: str = ""
    api_key_env: str = ""
    base_url: str = ""
    timeout: int = 0
    max_retries: int = 0
    # Generic provider-typed knobs. Empty / None means "fall back to the
    # next layer" — env vars, then upstream defaults.
    region: str = ""
    instance_name: str = ""
    bedrock: BedrockKeyConfig | None = None
    vertex: VertexKeyConfig | None = None
    azure: AzureKeyConfig | None = None
    tls: LLMTLSConfig | None = None

    def resolved_api_key(self) -> str:
        """Return the API key from env var first, then inline value.

        Resolution order:

        1. If ``api_key_env`` is explicitly set, read from that env var
           and return it if non-empty.
        2. Otherwise, if ``api_key`` is explicitly set inline, return
           it — users who hard-code a key in config.yaml expect it to
           win over the unified-key fallback.
        3. Finally, fall back to the canonical ``DEFENSECLAW_LLM_KEY``
           env var so operators can set exactly one env var and have
           every LLM-using component inherit it.

        Mirrors ``internal/config/config.go::LLMConfig.ResolvedAPIKey``
        after its v5 refinement — keeping these in sync is required by
        ``cli/tests/test_llm_env.py::ParityTests``.
        """
        if self.api_key_env:
            val = os.environ.get(self.api_key_env, "").strip()
            if val:
                return val
        if self.api_key:
            return self.api_key
        return os.environ.get(DEFENSECLAW_LLM_KEY_ENV, "").strip()

    def effective_timeout(self) -> int:
        return self.timeout if self.timeout > 0 else _DEFAULT_LLM_TIMEOUT

    def effective_max_retries(self) -> int:
        return self.max_retries if self.max_retries > 0 else _DEFAULT_LLM_MAX_RETRIES

    def provider_prefix(self) -> str:
        if self.provider:
            return self.provider.strip().lower()
        if "/" in self.model:
            return self.model.split("/", 1)[0].strip().lower()
        if is_bedrock_model_id(self.model):
            return "bedrock"
        return ""

    def keyless_auth_mode(self) -> str:
        """Return the Bedrock auth mode when it needs no API key, else "".

        ``instance_role``, ``profile`` and ``iam_credentials`` authenticate
        with the AWS credential chain, so an unset ``api_key_env`` is
        expected and must not be reported as a missing key.
        """
        if self.provider_prefix() not in ("bedrock", "amazon-bedrock") or self.bedrock is None:
            return ""
        mode = (self.bedrock.auth_mode or "").strip().lower() or "api_key"
        return "" if mode == "api_key" else mode

    def request_base_url(self) -> str:
        """``base_url`` as LiteLLM and the Python scanners must send it.

        The gateway's judge appends ``/v1/chat/completions`` to the host,
        while LiteLLM appends only ``/chat/completions`` to what it is given,
        so a bare host (``http://127.0.0.1:8000``) reached the two on
        different paths. For an OpenAI-style provider a base URL with no path
        gets ``/v1``; a URL with a path is used as written (GAP-0156). Mirrors
        ``LLMConfig.RequestBaseURL`` in internal/config/config.go.
        """
        url = (self.base_url or "").strip()
        if not url or self.provider_prefix() not in _OPENAI_STYLE_LLM_PROVIDERS:
            return self.base_url
        parts = urllib.parse.urlsplit(url)
        if parts.scheme and parts.netloc and parts.path in ("", "/") and not parts.query and not parts.fragment:
            return url.rstrip("/") + "/v1"
        return self.base_url

    def is_local_provider(self) -> bool:
        """Return True when the resolved provider runs on-box and
        doesn't need an API key (ollama, vllm, lm_studio) or when the
        base_url points at a loopback address."""
        if self.provider_prefix() in _LOCAL_LLM_PROVIDERS:
            return True
        if self.base_url:
            host = self.base_url.lower()
            if "127.0.0.1" in host or "localhost" in host or "[::1]" in host or host.startswith("unix:"):
                return True
        return False

    def needs_api_key(self) -> bool:
        """Return False when the provider authenticates without an API key.

        On-box runtimes take no key, and Bedrock with ``iam_credentials``,
        ``profile`` or ``instance_role`` auth signs requests with AWS
        credentials (the gateway's judge accepts an empty key for Bedrock).
        """
        return not (self.is_local_provider() or self.keyless_auth_mode())


@dataclass
class InspectLLMConfig:
    """DEPRECATED: pre-v5 Shared LLM configuration used by both
    skill-scanner and mcp-scanner. The v5 replacement is :class:`LLMConfig`
    at ``config.llm``; prefer ``Config.resolve_llm("scanners.skill")``
    or ``Config.resolve_llm("scanners.mcp")`` over reading this.

    This class remains for back-compat round-tripping and is populated
    from the legacy ``inspect_llm:`` block. ``load()`` migrates the
    values into ``config.llm`` so every new caller can go through
    :meth:`Config.resolve_llm`.
    """

    provider: str = ""
    model: str = ""
    api_key: str = ""
    api_key_env: str = ""
    base_url: str = ""
    timeout: int = 30
    max_retries: int = 3

    def resolved_api_key(self) -> str:
        """Return api_key from env var (if set) or direct value."""
        if self.api_key_env:
            val = os.environ.get(self.api_key_env, "")
            if val:
                return val
        return self.api_key


def cisco_ai_defense_api_base(endpoint: str) -> str:
    """Accept either spelling of the API v1 base; leave an unset endpoint empty.

    Mirrors the Go config helper for scanners and gateway clients.
    """
    base = (endpoint or "").strip().rstrip("/")
    if base and not base.endswith("/api/v1"):
        return base + "/api/v1"
    return base


@dataclass
class CiscoAIDefenseConfig:
    """Shared Cisco AI Defense configuration used by scanners and guardrail."""

    config_poll_interval_seconds: int | None = None

    endpoint: str = "https://us.api.inspect.aidefense.security.cisco.com"
    api_key: str = ""
    api_key_env: str = ""
    timeout_ms: int = 3000
    enabled_rules: list[str] = field(default_factory=list)

    def resolved_api_key(self) -> str:
        """Return api_key from env var (if set) or direct value."""
        if self.api_key_env:
            import os

            val = os.environ.get(self.api_key_env, "")
            if val:
                return val
        return self.api_key


# ---------------------------------------------------------------------------
# config_version 9 (single source of truth) types. They mirror
# internal/config/admission.go and internal/config/config_v9_types.go and the
# canonical schema. Python only loads and serializes them; the gateway
# compiles and enforces them.
# ---------------------------------------------------------------------------

CONFIG_VERSION_V9 = 9
ADMISSION_SEVERITIES = ("critical", "high", "medium", "low", "info")
ADMISSION_SHORTHANDS = ("block", "quarantine", "warn", "allow")


@dataclass
class AssetFileRef:
    """A file referenced by path and pinned by ``sha256:<hex>`` digest."""

    path: str = ""
    digest: str = ""


@dataclass
class AdmissionFirstParty:
    name: str = ""
    source_path_contains: list[str] = field(default_factory=list)
    reason: str = ""


@dataclass
class AdmissionAssetType:
    """One ``admission.<type>`` block; ``None`` and empty inherit ``defaults``.

    ``actions`` and each ``scanner_overrides`` value map a lower-case severity
    to a shorthand (block, quarantine, warn, allow) or an
    ``{install, file, runtime}`` mapping.
    """

    scan_on_install: bool | None = None
    allow_list_bypass_scan: bool | None = None
    actions: dict[str, Any] = field(default_factory=dict)
    scanner_overrides: dict[str, dict[str, Any]] = field(default_factory=dict)
    #: ``None`` inherits; an explicit ``[]`` allows nothing first party (as Go).
    first_party_allow_list: list[AdmissionFirstParty] | None = None


@dataclass
class AdmissionConfig:
    """``admission:``. Mirrors ``config.AdmissionConfig``."""

    defaults: AdmissionAssetType = field(default_factory=AdmissionAssetType)
    skill: AdmissionAssetType = field(default_factory=AdmissionAssetType)
    mcp: AdmissionAssetType = field(default_factory=AdmissionAssetType)
    plugin: AdmissionAssetType = field(default_factory=AdmissionAssetType)


@dataclass
class CustomRulePack:
    path: str = ""
    digest: str = ""


@dataclass
class GuardrailRuleSuppression:
    id: str = ""
    finding_pattern: str = ""
    entity_pattern: str = ""
    reason: str = ""


@dataclass
class GuardrailSensitiveTool:
    name: str = ""
    result_inspection: bool | None = None
    judge_result: bool | None = None
    min_entities_for_alert: int = 0


@dataclass
class GuardrailRulesConfig:
    """``guardrail[.connectors.C|.profiles.P].rules``. Mirrors
    ``config.GuardrailRulesConfig``; applied on the rule pack in field order."""

    protections: list[str] = field(default_factory=list)
    enable: list[str] = field(default_factory=list)
    disable: list[str] = field(default_factory=list)
    severity_overrides: dict[str, str] = field(default_factory=dict)
    suppressions: list[GuardrailRuleSuppression] = field(default_factory=list)
    sensitive_tools: list[GuardrailSensitiveTool] = field(default_factory=list)


@dataclass
class LLMCustomProviderTLS:
    ca_cert_file: str = ""
    insecure_skip_verify: bool = False


@dataclass
class LLMCustomProvider:
    """One ``llm_providers.custom`` entry; mirrors ``configs.Provider``."""

    name: str = ""
    domains: list[str] = field(default_factory=list)
    profile_id: str = ""
    env_keys: list[str] = field(default_factory=list)
    base_provider_type: str = ""
    base_url: str = ""
    allowed_requests: list[str] = field(default_factory=list)
    available_models: list[str] = field(default_factory=list)
    request_path_overrides: dict[str, str] = field(default_factory=dict)
    tls: LLMCustomProviderTLS | None = None
    bedrock: BedrockKeyConfig | None = None
    vertex: VertexKeyConfig | None = None
    azure: AzureKeyConfig | None = None
    extra_headers: dict[str, str] = field(default_factory=dict)


@dataclass
class LLMProvidersConfig:
    """``llm_providers:``; custom-providers.json is derived from it."""

    custom: list[LLMCustomProvider] = field(default_factory=list)
    ollama_ports: list[int] = field(default_factory=list)


@dataclass
class UpdateConfig:
    """``update:``. ``check`` ``None`` means on; ``source`` "" is the official
    release feed, otherwise an HTTPS mirror (signatures are always verified
    against the compiled release identity)."""

    check: bool | None = None
    channel: str = ""
    source: str = ""


EMERGENCY_STOP_LAYER_MODES = ("auto", "off")


@dataclass
class EmergencyStopLayersConfig:
    """Per-layer enforcement switches under ``emergency_stop.layers``."""

    sandbox: str = "auto"
    process: str = "auto"
    kernel: str = "auto"
    egress: str = "off"

    def validate(self) -> None:
        for name, value in (
            ("sandbox", self.sandbox),
            ("process", self.process),
            ("kernel", self.kernel),
            ("egress", self.egress),
        ):
            v = str(value or "").strip()
            if v not in EMERGENCY_STOP_LAYER_MODES:
                raise ValueError(
                    f"emergency_stop.layers.{name} must be 'auto' or 'off' (got {value!r})"
                )


@dataclass
class EmergencyStopConfig:
    """``emergency_stop:`` local Emergency Stop policy switches."""

    enabled: bool = True
    signed_inbox: bool = False
    layers: EmergencyStopLayersConfig = field(default_factory=EmergencyStopLayersConfig)

    def validate(self) -> None:
        self.layers.validate()


DECISION_MODEL_KEY_ENV = "DEFENSECLAW_DECISION_MODEL_KEY"
DECISION_MODEL_DEFAULT_ALLOW_THRESHOLD = 0.30
DECISION_MODEL_DEFAULT_BLOCK_THRESHOLD = 0.75
DECISION_MODEL_DEFAULT_TIMEOUT = 1.0
# "decide" is retired (owner 2026-11-13: a decision-model block is never final); it still loads and acts as escalate.
DECISION_MODEL_ON_CONFIDENT_BLOCK = ("escalate", "decide")
DECISION_MODEL_DEFAULT_BLOCK_RISK_SCORE = 1.5
# Wire protocols: System One ({model, state, questions}, Bearer token) and
# Google's Decisions API ({model, input, questions}, x-goog-api-key).
DECISION_MODEL_PROTOCOL_SYSTEM_ONE = "system-one"
DECISION_MODEL_PROTOCOL_GEMINI = "gemini-decisions"
DECISION_MODEL_PROTOCOLS = (DECISION_MODEL_PROTOCOL_SYSTEM_ONE, DECISION_MODEL_PROTOCOL_GEMINI)


@dataclass
class DecisionModelConfig:
    """``decision_model:``, the unified decision model.

    A small, fast model that speaks the System One protocol (``POST
    {model, state, questions}``; answers carry calibrated probabilities).
    The guardrail runs it in front of the LLM judge on tool calls and the
    skill scanner records its advisory score. Off by default.

    Shaped like the unified ``llm:`` block: ``api_key_env`` names the
    variable holding the bearer token (``DEFENSECLAW_DECISION_MODEL_KEY``
    when empty) and the value lives in the environment or
    ``~/.defenseclaw/.env``, never in config.yaml. ``credential`` names the
    protected credential a standalone managed host reads instead. Mirrors
    internal/config/decision_model.go::DecisionModelConfig.
    """

    enabled: bool = False
    model: str = ""
    base_url: str = ""
    # system-one (default) or gemini-decisions (Gemini Decision 1).
    protocol: str = ""
    api_key_env: str = ""
    credential: str = ""
    timeout: float = 0.0
    allow_threshold: float = 0.0
    block_threshold: float = 0.0
    on_confident_block: str = ""
    # A confident block also needs the risk score answer (0..2) at or above this; 0 = 1.5.
    block_risk_score: float = 0.0
    # A call the rules flagged never gets a confident block (it escalates); None = true.
    escalate_rule_flagged: bool | None = None
    # Session history the model sees: last N turns, calls only (None = 25, 0 = none, at most 100).
    history_turns: int | None = None
    # Add each tool's result (cut to 1 KB) to that history. Off by default.
    history_tool_results: bool = False
    # Flow questions that turn an unauthorized or off-task confident allow into an escalation; None = true.
    flow_guard: bool | None = None
    # Connectors whose hook-lane tool calls the model answers on its own
    # where the LLM judge does not run ("*" = all). Empty = only in front
    # of the judge. Omitted from YAML when empty.
    hook_connectors: list[str] = field(default_factory=list)

    def active(self) -> bool:
        return bool(self.enabled and self.base_url.strip() and self.model.strip())

    def effective_api_key_env(self) -> str:
        return self.api_key_env.strip() or DECISION_MODEL_KEY_ENV

    def effective_protocol(self) -> str:
        # Exact values only (validation_error refuses anything else), as in Go and the schema.
        return self.protocol or DECISION_MODEL_PROTOCOL_SYSTEM_ONE

    def effective_timeout(self) -> float:
        return self.timeout if self.timeout > 0 else DECISION_MODEL_DEFAULT_TIMEOUT

    def effective_allow_threshold(self) -> float:
        return self.allow_threshold if self.allow_threshold > 0 else DECISION_MODEL_DEFAULT_ALLOW_THRESHOLD

    def effective_block_threshold(self) -> float:
        return self.block_threshold if self.block_threshold > 0 else DECISION_MODEL_DEFAULT_BLOCK_THRESHOLD

    def effective_block_risk_score(self) -> float:
        return self.block_risk_score if self.block_risk_score > 0 else DECISION_MODEL_DEFAULT_BLOCK_RISK_SCORE

    def effective_escalate_rule_flagged(self) -> bool:
        return self.escalate_rule_flagged is not False

    def effective_history_turns(self) -> int:
        return 25 if self.history_turns is None else self.history_turns

    def effective_flow_guard(self) -> bool:
        return self.flow_guard is not False

    def effective_on_confident_block(self) -> str:
        return (self.on_confident_block or "").strip().lower() or "escalate"

    def resolved_api_key(self, data_dir: str) -> str:
        """The bearer token from the environment, then ``<data_dir>/.env``
        (the shared credential resolver); "" when unset."""
        from defenseclaw import credentials

        return credentials.resolve(self.effective_api_key_env(), data_dir).value.strip()

    def validation_error(self) -> str:
        """Return "" when the block is valid, else the first problem.
        Mirrors DecisionModelConfig.Validate in Go."""
        for name, value in (("allow_threshold", self.allow_threshold), ("block_threshold", self.block_threshold)):
            if not 0 <= value <= 1:
                return f"{name} must be between 0 and 1, got {value}"
        if self.effective_allow_threshold() >= self.effective_block_threshold():
            return (
                f"allow_threshold ({self.effective_allow_threshold()}) must be lower than "
                f"block_threshold ({self.effective_block_threshold()})"
            )
        if self.escalate_rule_flagged is not None and not isinstance(self.escalate_rule_flagged, bool):
            return f"escalate_rule_flagged must be true or false, got {self.escalate_rule_flagged!r}"
        if self.flow_guard is not None and not isinstance(self.flow_guard, bool):
            return f"flow_guard must be true or false, got {self.flow_guard!r}"
        if self.history_turns is not None and (
            isinstance(self.history_turns, bool)
            or not isinstance(self.history_turns, int)
            or not 0 <= self.history_turns <= 100
        ):
            return f"history_turns must be between 0 and 100, got {self.history_turns!r}"
        if not 0 <= self.block_risk_score <= 2:
            return f"block_risk_score must be between 0 and 2, got {self.block_risk_score}"
        if not 0 <= self.timeout <= 30:
            return f"timeout must be between 0 and 30 seconds, got {self.timeout}"
        if self.effective_on_confident_block() not in DECISION_MODEL_ON_CONFIDENT_BLOCK:
            return f"on_confident_block must be escalate or decide, got {self.on_confident_block!r}"
        if self.protocol not in ("", *DECISION_MODEL_PROTOCOLS):
            return f"protocol must be system-one or gemini-decisions, got {self.protocol!r}"
        if self.base_url.strip():
            err = decision_model_url_error(self.base_url)
            if err:
                return err
        if self.enabled:
            if not self.base_url.strip():
                return "enabled needs base_url (the decision model endpoint, e.g. http://127.0.0.1:8791/v1/systemone)"
            if not self.model.strip():
                return "enabled needs model (the model name the endpoint serves)"
        return ""


# Query parameters that carry a key or token. Mirrors decisionModelKeyQueryParams in Go.
_DECISION_MODEL_KEY_QUERY_PARAMS = frozenset({
    "key", "api_key", "apikey", "api-key", "x-goog-api-key", "access_token", "token",
    "auth_token", "auth", "secret", "client_secret", "password",
})


def decision_model_url_error(raw: str) -> str:
    """https anywhere, plain http only to loopback, no credentials in the URL.
    Mirrors config.ValidateDecisionModelURL in Go."""
    import ipaddress
    from urllib.parse import urlsplit

    try:
        parsed = urlsplit(raw.strip())
    except ValueError:
        return "base_url must be an absolute http(s) URL"
    if not parsed.netloc or not parsed.hostname:
        return "base_url must be an absolute http(s) URL"
    if parsed.username or parsed.password:
        return f"base_url must not carry credentials; put the token in {DECISION_MODEL_KEY_ENV}"
    from urllib.parse import parse_qsl

    for name, _value in parse_qsl(parsed.query, keep_blank_values=True):
        if name.lower() in _DECISION_MODEL_KEY_QUERY_PARAMS:
            return (
                f"base_url must not carry a key in its query string ({name}=); put the key in "
                f"{DECISION_MODEL_KEY_ENV} (decision_model.api_key_env)"
            )
    scheme = parsed.scheme.lower()
    if scheme == "https":
        return ""
    if scheme != "http":
        return f"base_url must use http or https, not {parsed.scheme!r}"
    host = parsed.hostname
    if host.lower() == "localhost":
        return ""
    try:
        if ipaddress.ip_address(host).is_loopback:
            return ""
    except ValueError:
        pass
    return "base_url must use https, or plain http only to a loopback host (127.0.0.1, ::1, localhost)"


def _merge_decision_model(raw: Any) -> DecisionModelConfig:
    raw = raw if isinstance(raw, dict) else {}

    def _num(key: str) -> float:
        try:
            return float(raw.get(key) or 0)
        except (TypeError, ValueError):
            return 0.0

    return DecisionModelConfig(
        enabled=raw.get("enabled") is True or str(raw.get("enabled", "")).strip().lower() == "true",
        model=str(raw.get("model", "") or ""),
        base_url=str(raw.get("base_url", "") or ""),
        protocol=str(raw.get("protocol", "") or ""),
        api_key_env=str(raw.get("api_key_env", "") or ""),
        credential=str(raw.get("credential", "") or ""),
        timeout=_num("timeout"),
        allow_threshold=_num("allow_threshold"),
        block_threshold=_num("block_threshold"),
        on_confident_block=str(raw.get("on_confident_block", "") or ""),
        block_risk_score=_num("block_risk_score"),
        # Strict: a YAML bool or nothing; anything else is kept as given so
        # validation_error reports it (Go refuses it at load too).
        escalate_rule_flagged=raw.get("escalate_rule_flagged"),
        history_turns=raw.get("history_turns"),
        history_tool_results=raw.get("history_tool_results") is True,
        flow_guard=raw.get("flow_guard"),
        hook_connectors=_decision_model_connector_list(raw.get("hook_connectors")),
    )


def _decision_model_connector_list(raw: Any) -> list[str]:
    """``decision_model.hook_connectors`` as a list of non-blank names."""
    if isinstance(raw, str):
        raw = [raw]
    if not isinstance(raw, list | tuple):
        return []
    return [str(item).strip() for item in raw if str(item).strip()]


@dataclass
class SkillScannerVirusTotal:
    enabled: bool = False
    api_key_env: str = ""
    upload_files: bool = False


@dataclass
class ScannerAnalyzerToggle:
    enabled: bool = False


@dataclass
class SkillScannerAnalyzers:
    virustotal: SkillScannerVirusTotal = field(default_factory=SkillScannerVirusTotal)
    aidefense: ScannerAnalyzerToggle = field(default_factory=ScannerAnalyzerToggle)
    osv: ScannerAnalyzerToggle = field(default_factory=ScannerAnalyzerToggle)


@dataclass
class SkillScannerTimeouts:
    scan_s: int = 0


@dataclass
class MCPScannerYARAConfig:
    include_bundled: bool | None = None
    extra_rules: list[AssetFileRef] = field(default_factory=list)


@dataclass
class SkillScannerConfig:
    # The recommended default: the quiet policy with the LLM judge (it runs
    # when the top-level llm: block resolves a model; see scanner/settings.py).
    use_llm: bool = True
    use_behavioral: bool = False
    enable_meta: bool = False
    use_trigger: bool = False
    llm_consensus_runs: int = 0
    policy: str = "quiet"
    lenient: bool = True
    # LLM overrides the top-level ``llm:`` block for the skill scanner.
    # Unset fields inherit from ``Config.llm`` via
    # ``Config.resolve_llm("scanners.skill")``.
    llm: LLMConfig = field(default_factory=LLMConfig)
    # config_version 9 scanner model (empty = unset; see the schema). The v8
    # keys binary, use_virustotal, use_aidefense and virustotal_api_key_env
    # are folded into ``analyzers`` for a version 8 source. Keep the literal
    # v8 key for Secure Client scanning; version 9 never writes it.
    virustotal_api_key: str = ""
    policy_file: AssetFileRef = field(default_factory=AssetFileRef)
    judge_source: str = ""
    fail_on_severity: str = ""
    review_queue_min: str = ""
    analyzers: SkillScannerAnalyzers = field(default_factory=SkillScannerAnalyzers)
    timeouts: SkillScannerTimeouts = field(default_factory=SkillScannerTimeouts)

    def resolved_virustotal_api_key(self) -> str:
        """Return the VirusTotal key from the variable ``analyzers.virustotal.api_key_env``
        names; an empty name falls back to ``VIRUSTOTAL_API_KEY``, the gateway's default
        and the name ``defenseclaw keys set`` stores (GAP-1936)."""
        return (
            os.environ.get(self.analyzers.virustotal.api_key_env or "VIRUSTOTAL_API_KEY", "")
            or self.virustotal_api_key
        )


@dataclass
class MCPScannerConfig:
    analyzers: str = "auto"
    scan_prompts: bool = False
    scan_resources: bool = False
    scan_instructions: bool = False
    # LLM overrides the top-level ``llm:`` block for the MCP scanner.
    llm: LLMConfig = field(default_factory=LLMConfig)
    # config_version 9 keys (empty = unset). ``analyzers`` stays the v8
    # comma-separated string here; a v9 list loads joined with commas.
    judge_source: str = ""
    yara: MCPScannerYARAConfig = field(default_factory=MCPScannerYARAConfig)
    #: What ``mcp set`` and the gateway's install admission do with a server
    #: they could not verify (its scan did not finish, or an OpenCode command
    #: outside the trusted prefixes): ``warn`` (unset) adds or keeps it with a
    #: warning and an audit record, ``block`` refuses it (strict). Unset is
    #: ``block`` on a managed standalone device.
    unverified_server: str = ""


@dataclass
class ScannersConfig:
    skill_scanner: SkillScannerConfig = field(default_factory=SkillScannerConfig)
    mcp_scanner: MCPScannerConfig = field(default_factory=MCPScannerConfig)
    # plugin_llm overrides the top-level ``llm:`` block for the plugin
    # scanner, which uses LiteLLM directly (not Bifrost). Per the plan,
    # plugin-scanner LLM calls intentionally bypass the guardrail to
    # avoid burning tokens on 3rd-party plugin analysis.
    plugin_llm: LLMConfig = field(default_factory=LLMConfig)
    codeguard: str = ""


# Sandbox profiles, loosest to strictest (mirrors OpenShellProfile* in
# internal/config/openshell.go).
OPENSHELL_PROFILES = ("open", "balanced", "strict")
# sandbox.llm and ``sandbox run --llm`` (mirrors OpenShellLLMChoices).
OPENSHELL_LLM_CHOICES = ("auto", "none", "anthropic", "claude-oauth", "openai", "bedrock", "gemini")
# openshell keys an administrator can lock against ``sandbox run`` flags
# (mirrors OpenShellLockableKeys).
OPENSHELL_LOCKABLE_KEYS = (
    "mcp.host_ports",
    "mcp.import",
    "pack",
    "profile",
    "resources",
    "workdir.mode",
    "workdir.unmask",
    "yolo",
)


@dataclass
class OpenShellGatewayConfig:
    name: str = ""
    workspace: str = ""


# sandbox.workdir.undo_ignored defaults (mirror
# DefaultOpenShellUndoIgnoredMaxMB and DefaultOpenShellUndoIgnoredDirs).
OPENSHELL_UNDO_IGNORED_MAX_MB = 500
OPENSHELL_UNDO_IGNORED_DIRS = ("node_modules", ".venv", "venv")


@dataclass
class SandboxUndoIgnoredConfig:
    """``sandbox.workdir.undo_ignored``: keep, with a mounted project's undo
    point, a copy of the dependency directories git ignores, so ``sandbox
    undo`` restores them (Linux mount mode; copy mode is unaffected)."""

    enabled: bool = False
    # 0 means OPENSHELL_UNDO_IGNORED_MAX_MB; an empty list the default names.
    max_mb: int = OPENSHELL_UNDO_IGNORED_MAX_MB
    dirs: list[str] = field(default_factory=lambda: list(OPENSHELL_UNDO_IGNORED_DIRS))


@dataclass
class SandboxWorkdirConfig:
    # Empty/zero values inherit the selected sandbox policy pack.
    mode: str = ""
    masks: list[str] = field(default_factory=list)
    unmask: list[str] = field(default_factory=list)
    max_upload_mb: int = 0
    git_depth: int = 200
    on_exit: str = "ask"
    undo_ignored: SandboxUndoIgnoredConfig = field(default_factory=SandboxUndoIgnoredConfig)


@dataclass
class SandboxEgressConfig:
    block: list[str] = field(default_factory=list)
    allow: list[str] = field(default_factory=list)
    ports: list[int] = field(default_factory=list)
    large_upload_mb: int = 0
    # Also cut the upload that crosses large_upload_mb, for every sandbox;
    # False follows the pack's egress.block_large_uploads.
    block_large_uploads: bool = False
    feed: str = ""
    # "Always" unblock and approval decisions the daemon writes; they lift
    # blocklist and allowlist refusals but never the private-address guard.
    unblocked: list[str] = field(default_factory=list)


@dataclass
class OpenShellImageConfig:
    base: str = ""
    supervisor: str = ""
    sandbox_runtime: str = ""
    pull_policy: str = ""
    registry_prefix: str = ""
    harness_versions: dict[str, str] = field(default_factory=dict)


@dataclass
class SandboxApprovalsConfig:
    debounce_ms: int = 3000
    agent_proposals: bool | None = None

    def agent_proposals_enabled(self) -> bool:
        return self.agent_proposals is None or bool(self.agent_proposals)


@dataclass
class SandboxVaultConfig:
    auto_capture: bool | None = None

    def auto_capture_enabled(self) -> bool:
        return self.auto_capture is None or bool(self.auto_capture)


@dataclass
class SandboxResourcesConfig:
    cpu: str = ""
    memory: str = ""


@dataclass
class SandboxMCPConfig:
    # ``import`` is a Python keyword; the YAML key stays ``import``
    # (see _serialize_openshell).
    import_: bool | None = None
    host_ports: list[int] = field(default_factory=list)


@dataclass
class SandboxAdminConfig:
    """Administrator sandbox constraints (``sandbox.admin``).

    Runtime-neutral (Go ``config.SandboxAdminConfig``): OpenShell sandboxes
    read it from ``sandbox.admin`` and ``guardrail.profiles.<p>.sandbox``,
    and Agent Substrate actors take the same floor.

    Every field is optional; ``None`` / empty imposes no constraint. The Go
    resolver (internal/sandbox/packs) enforces them at every decision point;
    ``required_pack``'s posture is a floor user keys and run flags cannot
    loosen, and ``required_pack_digest`` pins its content.
    """

    required_pack: str = ""
    required_pack_digest: str = ""
    min_profile: str = ""
    allow_yolo: bool | None = None
    allow_mount: bool | None = None
    allow_host_ports: bool | None = None
    allow_unblock: bool | None = None
    allow_learn_mode: bool | None = None
    allowed_harnesses: list[str] = field(default_factory=list)
    egress_block: list[str] = field(default_factory=list)
    egress_allow_only: list[str] = field(default_factory=list)
    # True blocks large uploads to first-seen hosts for every sandbox.
    block_large_uploads: bool = False
    require_copy_for: list[str] = field(default_factory=list)
    max_resources: SandboxResourcesConfig = field(default_factory=SandboxResourcesConfig)
    locked: list[str] = field(default_factory=list)
    # Managed identity-based sandbox floor keys (mirrors the Go fields of
    # the same names). The same type is ``sandbox.admin`` (the organization
    # floor) and ``guardrail.profiles.<p>.sandbox`` (a tighten-only overlay).
    # ``None`` is unset (no constraint); the schema refuses an explicit
    # empty list.
    allowed: bool | None = None
    required_for: list[str] | None = None
    when_unavailable: str = ""  # refuse | alert ("" = refuse)
    user_approvals: str = ""  # none | session ("" = unset)
    allowed_credentials: list[str] | None = None  # provider names or ["none"]
    on_silence: str = ""  # stop | alert
    max_silence_after: str = ""  # Go duration, >= 1m
    process_tree: bool | None = None
    foreign_sandboxes: str = ""  # stop | alert ("" = stop when managed)
    allow_upstream_telemetry: bool | None = None
    delete_stopped_after: str = ""  # Go duration or Nd, >= 1h
    request_access: str = ""  # <= 512 printable bytes
    # none refuses a Linux sandbox that wants the MicroVM driver where KVM
    # is not available (no docker fallback); none wins, docker never loosens.
    driver_fallback: str = ""  # docker | none ("" = unset)
    # The runtime keys (Go sandbox_runtime_keys.go, PLAN 7.3). ``runtimes``
    # applies on computers and in clusters; the others are Agent Substrate
    # keys that ``sandbox.admin`` refuses. None / "" is unset.
    runtimes: list[str] | None = None  # openshell | box | substrate (unset = no constraint)
    sandbox_class: str = ""  # gvisor | microvm (microvm wins)
    idle_suspend_after: str = ""  # Go duration, >= 1m (the shortest wins)
    idle_suspend_tasks: bool | None = None  # true opts --task runs into idle suspend (true wins)
    unattended_asks: str = ""  # deny | queue (deny wins)
    git_push: str = ""  # allow | ask | deny (deny wins; unset follows substrate.git.push_branch)
    ask_timeout: str = ""  # Go duration, 1m to 24h (the shortest wins)
    actor_secrets: list[str] | None = None  # exposed values (unset = none)
    # The egress ask keys (Go sandbox_ask_keys.go, GAP-0171): allowed hosts
    # that need an approval, and url rules (deny | ask) the egress callout
    # applies. Agent Substrate only; profiles add to substrate.admin's.
    ask_hosts: list[str] | None = None  # host or "*.<host>" (unset = none)
    url_rules: list[dict[str, Any]] | None = None  # {name, hosts, methods, path_prefix, action}




# The managed sandbox floor keys of SandboxAdminConfig, unset when None or
# "" (Go omitempty): a save never writes them unset.
_OPENSHELL_ADMIN_FLOOR_KEYS = (
    "allowed",
    "required_for",
    "when_unavailable",
    "user_approvals",
    "allowed_credentials",
    "on_silence",
    "max_silence_after",
    "process_tree",
    "foreign_sandboxes",
    "allow_upstream_telemetry",
    "delete_stopped_after",
    "request_access",
    "driver_fallback",
    "runtimes",
    "sandbox_class",
    "idle_suspend_after",
    "idle_suspend_tasks",
    "unattended_asks",
    "ask_timeout",
    "actor_secrets",
    "ask_hosts",
    "url_rules",
    "git_push",
)

# The Agent Substrate floor keys, refused in sandbox.admin (Go
# SandboxSubstrateOnlyKeys).
_SANDBOX_SUBSTRATE_ONLY_KEYS = (
    "sandbox_class",
    "idle_suspend_after",
    "idle_suspend_tasks",
    "unattended_asks",
    "ask_timeout",
    "actor_secrets",
    "ask_hosts",
    "url_rules",
    "git_push",
)


@dataclass
class EnterpriseOpenShellConfig:
    """``enterprise.sandbox.openshell`` as far as Python reads it: the compute driver.

    The other keys (``install``, ``driver_fallback``, ``version``,
    ``gateway_port``, ``e2fsprogs_dir``, ``allow_downgrade``) are the
    administrator's and the lifecycle's (internal/config/enterprise.go);
    Python never reads them, so it does not model them. They are not
    per-user ``openshell.*`` keys: a
    per-user config.yaml that carries one under ``openshell:`` is refused by
    the schema, and the per-user OpenShell gateway port is fixed (17670).
    """

    driver: str = ""  # docker | vm | auto ("" = vm on macOS, docker on Linux)


@dataclass
class EnterpriseCoworkVMSensorConfig:
    """Load-only mirror of the standalone Cowork host delivery block."""

    mode: str = "off"
    tenant: str = ""
    device: str = ""
    collector: str = ""
    vendor: str = ""
    source_dir: str = ""
    package_sha256: str = ""
    signature_sha256: str = ""


@dataclass
class SandboxOpenShellConfig:
    """The keys only the OpenShell backend reads (``sandbox.openshell``;
    config_version 9 kept them directly under ``openshell:``).

    Mirrors ``SandboxOpenShellConfig`` in internal/config/openshell.go.
    """

    binary: str = "openshell"
    gateway: OpenShellGatewayConfig = field(default_factory=OpenShellGatewayConfig)
    egress_port: int = 0
    # Keep the sandbox of a foreground one-prompt run (``sandbox run --keep``);
    # by default it goes when nothing is left in it to bring back or undo.
    keep_headless: bool = False
    image: OpenShellImageConfig = field(default_factory=OpenShellImageConfig)
    upstream_telemetry: bool = False
    token_delivery: str = "provider"
    # A PEM file of CA certificates sandboxes trust besides the image's public
    # roots (a TLS-inspecting proxy's root): absolute or "~/...". Sandbox images
    # built while it is set carry them; nothing comes from the host's store.
    trusted_ca_bundle: str = ""

    def effective_egress_port(self, api_port: int) -> int:
        """DefenseClaw egress proxy port; 0 means ``api_port + 2``."""
        if self.egress_port > 0:
            return self.egress_port
        return (api_port if api_port > 0 else 18970) + 2


@dataclass
class SandboxBoxDecisionLogConfig:
    allows: bool = False


@dataclass
class SandboxBoxConfig:
    """Preview Strands Box settings in a config_version 10 sandbox block."""

    binary: str = ""
    data_dir: str = ""
    decision_log: SandboxBoxDecisionLogConfig = field(default_factory=SandboxBoxDecisionLogConfig)


@dataclass
class SandboxConfig:
    """The sandbox integration (``sandbox:``; ``openshell:`` before
    config_version 10, which the loader maps in memory).

    Mirrors ``SandboxConfig`` in internal/config/openshell.go: the keys every
    backend reads, plus ``openshell`` for the OpenShell-only keys. Keys the
    sandbox policy pack governs (``profile``, ``yolo``, ``workdir.mode``,
    upload caps, egress lists, ``mcp.import``) stay empty unless the operator
    sets them, so they inherit the pack. The legacy openshell-sandbox (0.0.x)
    sub-keys ``policy_dir``, ``version``, ``auto_pair``, ``host_networking``,
    ``mode`` and ``sandbox_home`` are accepted and ignored (the v8 save only
    writes modeled fields that changed, so they stay on disk untouched; the
    config_version 9 migration drops ``mode`` and ``sandbox_home``).
    """

    enabled: bool = False
    # The backend new sandboxes use (sandbox_backends; --backend overrides
    # it). A config_version 9 file has none: it is OpenShell.
    backend: str = "openshell"
    ingress_port: int = 0
    pack: str = ""
    pack_dir: str = ""
    profile: str = ""
    yolo: bool | None = None
    # The model credential a run shares (``sandbox run --llm``'s default,
    # which the shell wrappers, the TUI and the macOS app take too).
    llm: str = "auto"
    workdir: SandboxWorkdirConfig = field(default_factory=SandboxWorkdirConfig)
    egress: SandboxEgressConfig = field(default_factory=SandboxEgressConfig)
    approvals: SandboxApprovalsConfig = field(default_factory=SandboxApprovalsConfig)
    vault: SandboxVaultConfig = field(default_factory=SandboxVaultConfig)
    resources: SandboxResourcesConfig = field(default_factory=SandboxResourcesConfig)
    harnesses: list[str] = field(default_factory=list)
    wrappers: list[str] = field(default_factory=list)
    mcp: SandboxMCPConfig = field(default_factory=SandboxMCPConfig)
    admin: SandboxAdminConfig = field(default_factory=SandboxAdminConfig)
    openshell: SandboxOpenShellConfig = field(default_factory=SandboxOpenShellConfig)
    box: SandboxBoxConfig = field(default_factory=SandboxBoxConfig)

    def effective_ingress_port(self, api_port: int) -> int:
        """Sandbox hook ingress port; 0 means ``api_port + 1``."""
        if self.ingress_port > 0:
            return self.ingress_port
        return (api_port if api_port > 0 else 18970) + 1


def api_bind_host(cfg: Any) -> str:
    """Return the address the gateway REST API listens on.

    An explicit ``gateway.api_bind``, else loopback. Mirrors ``APIBindHost``
    in internal/config/config.go, so every CLI caller (the upgrade, watchdog
    and status probes among them) agrees with the listener. Clients dial
    :func:`defenseclaw.gateway.gateway_api_client_host`, which maps an
    unspecified bind to a loopback address.
    """
    if cfg is None:
        return "127.0.0.1"
    bind = str(getattr(getattr(cfg, "gateway", None), "api_bind", "") or "").strip()
    return bind or "127.0.0.1"


@dataclass
class WatchConfig:
    debounce_ms: int = 500
    auto_block: bool = True
    rescan_enabled: bool = True
    rescan_interval_min: int = 60


@dataclass
class GatewayWatcherSkillConfig:
    enabled: bool = True
    # Same default as the gateway's viper default (GAP-2357).
    take_action: bool = True
    dirs: list[str] = field(default_factory=list)


@dataclass
class GatewayWatcherPluginConfig:
    enabled: bool = True
    take_action: bool = True
    dirs: list[str] = field(default_factory=list)


@dataclass
class GatewayWatcherMCPConfig:
    # Same default as the gateway's viper default (GAP-2382).
    take_action: bool = True


@dataclass
class GatewayWatcherConfig:
    enabled: bool = True
    skill: GatewayWatcherSkillConfig = field(default_factory=GatewayWatcherSkillConfig)
    plugin: GatewayWatcherPluginConfig = field(default_factory=GatewayWatcherPluginConfig)
    mcp: GatewayWatcherMCPConfig = field(default_factory=GatewayWatcherMCPConfig)


@dataclass
class GatewayWatchdogConfig:
    enabled: bool = True
    interval: int = 30
    debounce: int = 2


@dataclass
class GatewayConfigReloadConfig:
    mode: str = "hot"


@dataclass
class GatewayConfig:
    host: str = "127.0.0.1"
    port: int = 18789
    fleet_mode: str = ""
    api_bind: str = ""
    token: str = ""
    token_env: str = ""
    device_key_file: str = ""
    auto_approve_safe: bool = False
    reconnect_ms: int = 800
    max_reconnect_ms: int = 15000
    approval_timeout_s: int = 30
    api_port: int = 18970
    config_reload: GatewayConfigReloadConfig = field(default_factory=GatewayConfigReloadConfig)
    watcher: GatewayWatcherConfig = field(default_factory=GatewayWatcherConfig)
    watchdog: GatewayWatchdogConfig = field(default_factory=GatewayWatchdogConfig)

    def resolved_token(self) -> str:
        """Return the DefenseClaw master gateway token.

        Mirror of ``GatewayConfig.ResolvedToken`` in internal/config/config.go;
        the two must agree. Resolution order:

        1. ``self.token_env`` - an operator-chosen variable name, unless it
           names ``OPENCLAW_GATEWAY_TOKEN``.
        2. ``DEFENSECLAW_GATEWAY_TOKEN`` - the name the gateway mints into
           ``~/.defenseclaw/.env`` (EnsureGatewayToken).
        3. ``self.token`` - the literal from ``config.yaml``.

        ``OPENCLAW_GATEWAY_TOKEN`` is never the master (R-TOK): it is only the
        credential the gateway presents to the OpenClaw WebSocket, and the
        OpenClaw account, its plugins and any tool that reads openclaw.json
        hold it. A candidate whose value equals it is skipped too, because a
        1.0.9 adoption wrote the OpenClaw token under both names; the gateway
        and ``defenseclaw migrate`` mint a separate master then. SecretRef text
        an earlier build saved as a token is never one (#1404).

        Returns the empty string when no token is reachable; callers gate on
        the truthiness, so empty == "unauthenticated".
        """
        from defenseclaw.connector_paths import is_secret_ref_text

        openclaw = os.environ.get(OPENCLAW_GATEWAY_TOKEN_ENV, "").strip()

        def usable(value: str) -> bool:
            return bool(value) and not is_secret_ref_text(value) and value.strip() != openclaw

        token_env = (self.token_env or "").strip()
        for name in (token_env, _GATEWAY_TOKEN_ENV_NAME):
            if not name or is_openclaw_gateway_token_env(name):
                continue
            val = os.environ.get(name, "")
            if usable(val):
                return val
        return self.token if usable(self.token) else ""


# The DefenseClaw master gateway token and the OpenClaw WebSocket credential
# (R-TOK). They are separate values; see GatewayConfig.resolved_token.
_GATEWAY_TOKEN_ENV_NAME = "DEFENSECLAW_GATEWAY_TOKEN"
OPENCLAW_GATEWAY_TOKEN_ENV = "OPENCLAW_GATEWAY_TOKEN"


def is_openclaw_gateway_token_env(name: str) -> bool:
    """True when *name* is ``OPENCLAW_GATEWAY_TOKEN`` (any case on Windows)."""
    name = (name or "").strip()
    if os.name == "nt":
        return name.upper() == OPENCLAW_GATEWAY_TOKEN_ENV
    return name == OPENCLAW_GATEWAY_TOKEN_ENV


@dataclass
class SeverityAction:
    file: str = "none"
    runtime: str = "enable"
    install: str = "none"


@dataclass
class AssetRuntimeDetectionConfig:
    enabled: bool = True
    terminal_commands: bool = True
    unknown_terminal_mcp: str = "observe"


@dataclass
class AssetPolicyRule:
    name: str = ""
    connector: str = ""
    reason: str = ""
    url: str = ""
    command: str = ""
    args_prefix: list[str] = field(default_factory=list)
    transport: str = ""
    source_path_contains: list[str] = field(default_factory=list)


@dataclass
class AssetPolicyToolRule:
    name: str = ""
    connector: str = ""
    reason: str = ""


@dataclass
class AssetToolPolicy:
    """``asset_policy.tool``: explicit tool allow/deny lists."""

    allowed: list[AssetPolicyToolRule] = field(default_factory=list)
    denied: list[AssetPolicyToolRule] = field(default_factory=list)


@dataclass
class AssetTypePolicy:
    default: str = "allow"
    registry_required: bool = False
    registry: list[AssetPolicyRule] = field(default_factory=list)
    allowed: list[AssetPolicyRule] = field(default_factory=list)
    denied: list[AssetPolicyRule] = field(default_factory=list)
    runtime_detection: AssetRuntimeDetectionConfig = field(default_factory=AssetRuntimeDetectionConfig)
    # registry_empty_action mirrors the Go-side
    # AssetTypePolicy.RegistryEmptyAction. When `registry_required`
    # is on AND `registry` is empty, this controls admission:
    # "deny" (default, fail-closed) / "warn" / "allow". The Python
    # CLI doesn't make admission decisions but surfaces the field
    # in `registry require` so operators see the implication of an
    # empty list before the gateway starts denying traffic.
    registry_empty_action: str = "deny"


def _default_runtime_asset_type_policy() -> AssetTypePolicy:
    return AssetTypePolicy()


def _default_nonruntime_asset_type_policy() -> AssetTypePolicy:
    return AssetTypePolicy(
        runtime_detection=AssetRuntimeDetectionConfig(
            enabled=False,
            terminal_commands=False,
            unknown_terminal_mcp="observe",
        ),
    )


@dataclass
class PerConnectorAssetTypePolicy:
    """Per-connector scalar overrides for one asset type (OTHER-7).

    Scalars-only, mirroring :class:`PerConnectorGuardrailConfig`: an empty
    ``default`` / ``registry_empty_action`` or a ``None``
    ``registry_required`` inherits the global :class:`AssetTypePolicy`
    value (the ``None`` pointer mirrors the Go ``*bool`` inherit-on-nil
    semantics). Rule lists (``registry`` / ``allowed`` / ``denied``) and
    ``runtime_detection`` are deliberately NOT per-connector — they stay on
    the global per-type policy and are filtered by ``rule.connector`` at
    match time. Mirrors ``PerConnectorAssetTypePolicy`` in
    ``internal/config/asset_policy.go``.
    """

    default: str = ""
    registry_required: bool | None = None
    registry_empty_action: str = ""


@dataclass
class PerConnectorAssetPolicy:
    """Per-connector ``asset_policy`` overrides keyed by connector name.

    Mirrors ``PerConnectorAssetPolicy`` in
    ``internal/config/asset_policy.go``. ``mode`` empty inherits the global
    ``asset_policy.mode``; each per-type block, when present, overrides only
    the scalars it sets and inherits the rest. A ``None`` per-type block
    means "inherit the global per-type policy entirely".
    """

    mode: str = ""
    mcp: PerConnectorAssetTypePolicy | None = None
    skill: PerConnectorAssetTypePolicy | None = None
    plugin: PerConnectorAssetTypePolicy | None = None


@dataclass
class AssetPolicyConfig:
    enabled: bool = False
    mode: str = "observe"
    mcp: AssetTypePolicy = field(default_factory=_default_runtime_asset_type_policy)
    skill: AssetTypePolicy = field(default_factory=_default_nonruntime_asset_type_policy)
    plugin: AssetTypePolicy = field(default_factory=_default_nonruntime_asset_type_policy)
    tool: AssetToolPolicy = field(default_factory=AssetToolPolicy)
    # Per-connector overrides keyed by connector name (OTHER-7). Empty/absent
    # preserves the legacy global-only behavior. Only the scalar settings are
    # per-connector; rule lists + runtime_detection stay on the global per-type
    # policy. Resolution goes through the ``effective_*`` methods, never by
    # reading the map directly. Mirrors ``AssetPolicyConfig.Connectors`` in
    # ``internal/config/asset_policy.go`` and the ``guardrail.connectors`` shape.
    connectors: dict[str, PerConnectorAssetPolicy] = field(default_factory=dict)

    def _connector_override(self, connector: str) -> PerConnectorAssetPolicy | None:
        """Return the override block for ``connector`` if configured.

        An empty connector name or empty map yields ``None`` so callers fall
        through to the global value. Lookup is connector-name-insensitive
        (exact key first, then via ``connector_paths.normalize``), mirroring
        :meth:`GuardrailConfig._connector_override` and the Go
        ``connectorOverride``.
        """
        if not connector or not self.connectors:
            return None
        pc = self.connectors.get(connector)
        if pc is not None:
            return pc
        want = connector_paths.normalize(connector)
        for name, entry in self.connectors.items():
            if connector_paths.normalize(name) == want:
                return entry
        return None

    def effective_mode(self, connector: str = "") -> str:
        """Per-connector override > global mode > ``"observe"``."""
        pc = self._connector_override(connector)
        if pc is not None and pc.mode.strip():
            return pc.mode.strip()
        if self.mode.strip():
            return self.mode.strip()
        return "observe"

    def effective_asset_type_policy(self, connector: str, target_type: str) -> AssetTypePolicy | None:
        """Resolve the effective per-type policy for a connector.

        Returns a copy of the global per-type :class:`AssetTypePolicy` with
        only the three scalars (``default`` / ``registry_required`` /
        ``registry_empty_action``) overridden where the per-connector entry
        sets them; the rule lists and ``runtime_detection`` stay the global
        policy's. Returns ``None`` for an unsupported target type so the
        caller can fall through to its allow-unsupported path. Mirrors the Go
        ``assetPolicyFor(connector, targetType)`` overlay.
        """
        if target_type not in ("mcp", "skill", "plugin"):
            return None
        base: AssetTypePolicy = getattr(self, target_type)
        pc = self._connector_override(connector)
        override = getattr(pc, target_type, None) if pc is not None else None
        if override is None:
            return base
        changes: dict[str, Any] = {}
        if override.default.strip():
            changes["default"] = override.default.strip()
        if override.registry_required is not None:
            changes["registry_required"] = override.registry_required
        if override.registry_empty_action.strip():
            changes["registry_empty_action"] = override.registry_empty_action.strip().lower()
        if not changes:
            return base
        return replace(base, **changes)

    def validate(self) -> None:
        """Validate per-connector asset_policy VALUE invariants only.

        Mirrors :meth:`GuardrailConfig.validate` over the NEW
        ``asset_policy.connectors`` map: rejects empty / alias-duplicate
        connector names and checks each override's enum values (``mode`` and
        the per-type ``default`` / ``registry_empty_action`` scalars). It
        deliberately does NOT re-validate the global asset_policy fields
        (those predate per-connector support and were never gated by
        ``load()``) and never touches the connector registry — unknown
        connector identity is left to the gateway boot loop, exactly like
        guardrail. Raises :class:`ValueError` on the first violation.
        """
        seen: dict[str, str] = {}
        for name in sorted(self.connectors):
            if not name.strip():
                raise ValueError("asset_policy.connectors: empty connector name is not allowed")
            norm = connector_paths.normalize(name)
            if norm in seen:
                raise ValueError(
                    f"asset_policy.connectors: {seen[norm]!r} and {name!r} refer "
                    f"to the same connector {norm!r}; keep only one"
                )
            seen[norm] = name
            pc = self.connectors[name]
            try:
                _validate_asset_policy_mode(pc.mode)
                for ttype in ("mcp", "skill", "plugin"):
                    block = getattr(pc, ttype, None)
                    if block is not None:
                        _validate_asset_type_default(block.default)
                        _validate_registry_empty_action(block.registry_empty_action)
            except ValueError as exc:
                raise ValueError(f"asset_policy.connectors[{name!r}]: {exc}") from exc


def _validate_asset_policy_mode(mode: str) -> None:
    if (mode or "").strip().lower() not in {"", "observe", "action"}:
        raise ValueError(f'invalid asset_policy mode {mode!r} (want "observe" or "action")')


def _validate_asset_type_default(value: str) -> None:
    if (value or "").strip().lower() not in {"", "allow", "deny", "block"}:
        raise ValueError(f'invalid asset_policy default {value!r} (want "allow" or "deny")')


def _validate_registry_empty_action(value: str) -> None:
    if (value or "").strip().lower() not in {"", "deny", "warn", "allow", "block"}:
        raise ValueError(f'invalid registry_empty_action {value!r} (want "deny", "warn", or "allow")')


# ---------------------------------------------------------------------------
# Registries — external skill / MCP catalog sources that feed
# ``asset_policy.{skill,mcp}.registry`` via the `defenseclaw registry sync`
# pipeline. The block is round-tripped through load/save so operator-added
# sources survive process restarts; the on-disk index lives separately
# under ``~/.defenseclaw/registries/<id>/index.json`` (see
# defenseclaw.registries.cache).
# ---------------------------------------------------------------------------

REGISTRY_KINDS: tuple[str, ...] = (
    "clawhub",
    "smithery",
    "skills_sh",
    "http_yaml",
    "http_json",
    "git",
    "file",
)
"""Allow-list of recognised registry source kinds.

Anything outside this set is rejected at validation time by both the
CLI (``registry add --kind ...``) and the loader. Adding a new kind
requires a matching adapter under ``cli/defenseclaw/registries/`` and a
corresponding match in :func:`registries.adapters.dispatch`.
"""

REGISTRY_CONTENT_TYPES: tuple[str, ...] = ("skill", "mcp", "both")


@dataclass
class RegistrySource:
    """One registry source entry inside ``registries.sources[]``.

    Mirrors the Go-side ``internal/config.RegistrySource``. Field
    semantics:

    * ``id``                  — operator-chosen identifier (unique,
                                kebab-case recommended). Used as the
                                ``Reason: "registry:<id>"`` provenance
                                tag on every promoted ``AssetPolicyRule``
                                and as the cache directory name.
    * ``kind``                — one of :data:`REGISTRY_KINDS`. Selects
                                which adapter handles ``fetch()``.
    * ``url``                 — manifest URL / git URL / local path.
                                Empty for ``kind="clawhub"`` (uses the
                                npm openclaw package by convention).
    * ``content``             — declared content type — must be one of
                                :data:`REGISTRY_CONTENT_TYPES`. Adapters
                                that publish only one type (clawhub /
                                smithery) ignore this field.
    * ``auth_env``            — env var holding a bearer token, never
                                the literal token. Empty disables auth.
    * ``enabled``             — when False the source is preserved in
                                config but skipped by ``sync --all``.
    * ``last_sync``           — ISO-8601 UTC timestamp; populated by
                                the sync command on success.
    * ``last_status``         — ``ok`` or ``error: <reason>``.
    """

    id: str = ""
    kind: str = "http_yaml"
    url: str = ""
    content: str = "skill"
    auth_env: str = ""
    enabled: bool = True
    last_sync: str = ""
    last_status: str = ""


@dataclass
class RegistriesConfig:
    sources: list[RegistrySource] = field(default_factory=list)


@dataclass
class FirewallConfig:
    config_file: str = ""
    rules_file: str = ""
    anchor_name: str = "com.defenseclaw"


@dataclass
class JudgeConfig:
    enabled: bool = False
    injection: bool = True
    pii: bool = True
    pii_prompt: bool = True
    pii_completion: bool = True
    tool_injection: bool = True
    # ``exfil`` runs a dedicated data-exfiltration judge that asks the
    # LLM whether a prompt is trying to read or exfiltrate sensitive
    # files / credentials / secrets. Distinct from the injection judge
    # (which asks "are you overriding my instructions?") and the PII
    # judge (which only fires on substring PII). Mirrors the Go-side
    # ``JudgeConfig.Exfil`` field — round-tripped through ``config.yaml``
    # so the operator's choice survives a process restart.
    exfil: bool = True
    timeout: float = 30.0
    # ``hook_connectors`` gates the hook-lane judge per connector
    # (mirrors Go ``JudgeConfig.HookConnectors``): hook connectors
    # listed here forward prompts / tool results to the LLM judge in
    # addition to the regex + Cisco AID lanes. Empty = hook lane off
    # (the proxy lane is unaffected); ``"*"`` enables every connector.
    hook_connectors: list[str] = field(default_factory=list)
    # Hook-lane judge timeout in seconds (Go ``JudgeConfig.HookTimeout``).
    # 0 means the gateway default (8s, sized under the hook scripts'
    # ``curl --max-time 10`` budget — the proxy lane's 30s would let the
    # client hang up before a verdict lands).
    hook_timeout: float = 0.0
    # What the tool judge does with a call that sends data to a destination the
    # user's task does not name (Go ``JudgeConfig.IntentScope``): ``"shadow"``
    # (record only, the built-in default) or ``"off"``.
    intent_scope: str = ""
    # Most judge calls sent to the judge model at once (Go
    # ``JudgeConfig.MaxParallel``); 0 = no limit. With a limit, tool-call
    # judging goes ahead of prompt judging (#1395).
    max_parallel: int = 0
    # Additional fields for an OpenAI-compatible judge request.
    extra_body: dict[str, Any] = field(default_factory=dict)
    # Preserve an operator's explicit unlimited setting across load/save.
    _max_parallel_explicit_zero: bool = False
    # Log judge prompts and responses (was DEFENSECLAW_JUDGE_TRACE).
    trace: bool = False
    # LLM overrides the top-level ``llm:`` block for the LLM judge.
    # Prefer ``Config.resolve_llm("guardrail.judge")`` over reading this
    # directly; the legacy ``model``/``api_key_env``/``api_base`` fields
    # below are kept only for pre-v5 round-tripping.
    llm: LLMConfig = field(default_factory=LLMConfig)
    # DEPRECATED (v<5): migrated into ``llm`` at load time.
    model: str = ""
    api_key_env: str = ""
    api_base: str = ""
    fallbacks: list[str] = field(default_factory=list)
    adjudication_timeout: float = 5.0


@dataclass
class WebhookConfig:
    # Mirrors ``internal/config.WebhookConfig`` (notifier webhook, not an
    # audit sink). See the published webhook guide:
    # https://cisco-ai-defense.github.io/defenseclaw/docs/observability/webhooks/
    #
    # ``name`` is the CLI-visible identifier used by
    # ``defenseclaw setup webhook {enable,disable,remove,show,test}``.
    # It is round-tripped through load/save so that ``config.save()``
    # doesn't silently drop the operator's chosen name. Empty values
    # are stripped in ``_config_to_dict`` to mirror Go's ``omitempty``.
    #
    # ``cooldown_seconds`` is tri-state to match the Go pointer
    # (``*int``) — see ``internal/gateway/webhook.go``
    # ``webhookDefaultCooldown = 300s``:
    #   * ``None``  → YAML key absent / null; dispatcher applies its
    #                 default cooldown (currently 300s).
    #   * ``0``     → explicit "dispatch every matching event"; kept
    #                 verbatim on round-trip so the YAML ``0`` doesn't
    #                 silently collapse back to "default 300s".
    #   * ``> 0``   → explicit minimum seconds between dispatches per
    #                 (webhook, event_category) pair.
    name: str = ""
    url: str = ""
    type: str = "generic"
    secret_env: str = ""
    room_id: str = ""
    min_severity: str = "HIGH"
    events: list[str] = field(default_factory=list)
    timeout_seconds: int = 10
    cooldown_seconds: int | None = None
    enabled: bool = False

    def resolved_secret(self) -> str:
        """Return the webhook secret/token from the env var."""
        if self.secret_env:
            return os.environ.get(self.secret_env, "")
        return ""


@dataclass
class PerConnectorObservability:
    """Per-connector notification override keyed by connector name.

    Telemetry routing belongs exclusively to canonical v8 destinations and
    routes. This compatibility child models only connector-specific webhooks,
    with the same tri-state semantics as the Go ``*[]T`` field:

    * ``None``       — key absent; INHERIT the global list. This is the
                       default and the safety fallback: a connector with
                       no per-connector config still emits to the global
                       webhooks (no silent drop).
    * present list   — OVERRIDE: route this connector's events to exactly
                       these entries. An explicit empty list ``[]``
                       suppresses the global list for that connector.
    """

    webhooks: list[WebhookConfig] | None = None


TOKENOMICS_ROLES = ("agent", "judge", "decision_model", "ai_defense", "router_classifier")
TOKENOMICS_METRIC_LABELS = ("connector", "provider", "model", "route_decision", "call_role", "profile")


@dataclass
class PriceRates:
    """Per-million-token USD rates. ``None`` is absent (never 0)."""

    input_per_mtok: float | None = None
    output_per_mtok: float | None = None
    cache_read_per_mtok: float | None = None
    cache_write_per_mtok: float | None = None
    reasoning_per_mtok: float | None = None


@dataclass
class PriceLongContext(PriceRates):
    """The long-context tier of a price row: the whole call is priced at these
    rates when its prompt (input tokens, cached ones included) is over
    ``above_input_tokens`` (mirrors ``config.LongContextPriceConfig``)."""

    above_input_tokens: int = 0


@dataclass
class PriceEntry(PriceRates):
    provider: str = ""
    model: str = ""
    long_context: PriceLongContext | None = None


@dataclass
class PricingConfig:
    """``observability.pricing`` (mirrors ``config.PricingConfig``)."""

    version: str = ""
    models: list[PriceEntry] = field(default_factory=list)
    ai_defense_per_call_usd: float | None = None
    unknown_model: str = "omit"
    fallback: PriceRates = field(default_factory=PriceRates)


@dataclass
class TokenomicsConfig:
    """``observability.tokenomics`` (mirrors ``config.TokenomicsConfig``). Off by default."""

    enabled: bool = False
    record_routing_provenance: bool = True
    roles: list[str] = field(default_factory=list)
    native_claudecode: bool = True
    native_codex: bool = True
    cost_compute: bool = True
    cost_currency: str = "USD"
    cost_keep_reported: bool = True
    local_store_enabled: bool = False
    local_store_retention_days: int = 30
    metric_labels: list[str] = field(default_factory=lambda: list(TOKENOMICS_METRIC_LABELS))


@dataclass
class ObservabilityConfig:
    """Notification-only connector compatibility inside ``observability``.

    ``connectors`` maps a connector name to its
    :class:`PerConnectorObservability` override. Empty/absent preserves the
    global webhook behavior. Telemetry destinations are deliberately absent:
    the strict v8 schema rejects connector-local destination ownership.
    """

    connectors: dict[str, PerConnectorObservability] = field(default_factory=dict)
    tokenomics: TokenomicsConfig = field(default_factory=TokenomicsConfig)
    pricing: PricingConfig = field(default_factory=PricingConfig)

    def _connector_override(self, connector: str) -> PerConnectorObservability | None:
        """Return the override block for ``connector`` if configured.

        Lookup is connector-name-insensitive (exact key first, then via
        ``connector_paths.normalize``), mirroring
        :meth:`AssetPolicyConfig._connector_override`.
        """
        if not connector or not self.connectors:
            return None
        pc = self.connectors.get(connector)
        if pc is not None:
            return pc
        want = connector_paths.normalize(connector)
        for name, entry in self.connectors.items():
            if connector_paths.normalize(name) == want:
                return entry
        return None

    def effective_webhooks(
        self,
        connector: str,
        global_webhooks: list[WebhookConfig] | None,
    ) -> list[WebhookConfig]:
        """Resolve the webhooks a connector's events route to.

        Per-connector override (when the ``webhooks`` dimension is set)
        wins; otherwise inherit ``global_webhooks`` (``cfg.webhooks``).
        """
        pc = self._connector_override(connector)
        if pc is not None and pc.webhooks is not None:
            return list(pc.webhooks)
        return list(global_webhooks or [])

    def validate(self) -> None:
        """Reject empty / alias-duplicate connector names.

        Value-only check mirroring :meth:`AssetPolicyConfig.validate` —
        never touches the connector registry. Raises :class:`ValueError`
        on the first violation.
        """
        seen: dict[str, str] = {}
        for name in sorted(self.connectors):
            if not name.strip():
                raise ValueError("observability.connectors: empty connector name is not allowed")
            norm = connector_paths.normalize(name)
            if norm in seen:
                raise ValueError(
                    f"observability.connectors: {seen[norm]!r} and {name!r} refer "
                    f"to the same connector {norm!r}; keep only one"
                )
            seen[norm] = name


@dataclass
class HILTConfig:
    enabled: bool = False
    min_severity: str = "HIGH"


@dataclass
class PerConnectorGuardrailConfig:
    """Per-connector guardrail overrides (hook-based connectors only).

    Mirrors ``config.PerConnectorGuardrailConfig`` in
    ``internal/config/config.go``. Every field is optional: an unset
    (empty / ``None``) field inherits the global :class:`GuardrailConfig`
    value via the ``effective_*`` resolvers. ``hilt`` is ``None`` to mean
    "inherit the global HILT block"; a present block (even an empty one)
    explicitly overrides it.
    """

    mode: str = ""
    hilt: HILTConfig | None = None
    hook_fail_mode: str = ""
    block_message: str = ""
    rule_pack: str = ""
    rules: GuardrailRulesConfig | None = None
    # Per-connector on/off switch toggled by
    # ``defenseclaw guardrail {enable,disable} --connector X``. ``None``
    # (the default) means "inherit the default (enabled)" — the connector
    # stays active exactly as before. ``False`` means the operator
    # explicitly disabled this one connector: the Go boot loop drops it
    # from the active set so its hooks are torn down (per-connector analog
    # of the global ``guardrail disable``), while its other policy fields
    # are retained so re-enable restores it with no re-prompt. Resolved via
    # :meth:`GuardrailConfig.effective_enabled`; never read directly.
    enabled: bool | None = None
    # Tool-call block and alert levels for this connector (``CRITICAL`` |
    # ``HIGH`` | ``MEDIUM`` | ``LOW``). Empty inherits the global
    # ``guardrail.block_at`` / ``alert_at``, then the rule pack's profile.
    # Resolved via :meth:`GuardrailConfig.effective_block_at` /
    # :meth:`GuardrailConfig.effective_alert_at`.
    block_at: str = ""
    alert_at: str = ""
    # guardrail.connectors.<c>.cascade (and profiles' connectors): this scope's
    # guardrail.cascade settings, kept as written; the gateway validates and
    # resolves them (internal/config/cascade.go).
    cascade: dict[str, Any] = field(default_factory=dict)


@dataclass
class GuardrailProfileMatchSubstrate:
    """``match.substrate``: Substrate actors by atespace, template or workload."""

    atespaces: list[str] = field(default_factory=list)
    templates: list[str] = field(default_factory=list)
    workloads: list[str] = field(default_factory=list)


@dataclass
class GuardrailProfileMatch:
    """Subjects one ``guardrail.profile_assignments`` entry selects.

    Mirrors ``config.ProfileMatch`` in ``internal/config/guardrail_profiles.go``.
    Set keys combine with AND, the values of one key with OR.
    """

    groups: list[str] = field(default_factory=list)
    users: list[str] = field(default_factory=list)
    connectors: list[str] = field(default_factory=list)
    agents: list[str] = field(default_factory=list)
    # Agent Substrate actors (``config.ProfileMatchSubstrate``); None = unset.
    substrate: GuardrailProfileMatchSubstrate | None = None


@dataclass
class GuardrailProfileAssignment:
    """One ``guardrail.profile_assignments`` entry (the strictest match wins).

    Mirrors ``config.ProfileAssignment``.
    """

    profile: str = ""
    match: GuardrailProfileMatch = field(default_factory=GuardrailProfileMatch)


@dataclass
class GuardrailProfile:
    """One ``guardrail.profiles`` entry: identity-based guardrail overrides.

    Mirrors ``config.GuardrailProfile``. Unset fields inherit. ``enabled`` and
    ``hook_fail_mode`` are not allowed in a profile (the gateway rejects them
    because both are baked into the installed hooks); they are modeled only
    so a load/save round-trip preserves them for that check instead of
    silently dropping them.
    """

    description: str = ""
    mode: str = ""
    block_at: str = ""
    alert_at: str = ""
    hilt: HILTConfig | None = None
    rule_pack: str = ""
    rules: GuardrailRulesConfig | None = None
    block_message: str = ""
    connectors: dict[str, PerConnectorGuardrailConfig] = field(default_factory=dict)
    # Tightens sandbox.admin for subjects of this profile; None adds nothing.
    sandbox: SandboxAdminConfig | None = None
    # Tightens routing.admin for subjects of this profile (Go
    # RoutingPolicyConfig); kept as a mapping, None adds nothing.
    routing: dict[str, Any] | None = None
    enabled: bool | None = None
    hook_fail_mode: str = ""
    # guardrail.profiles.<p>.cascade, kept as written (the gateway validates).
    cascade: dict[str, Any] = field(default_factory=dict)
    # Rank under guardrail.profile_selection: priority (1 is the highest, 0
    # unset) and the enterprise.owner_selection.overlays key that applies
    # when the profile owns the machine. Mirror ``GuardrailProfile.Priority``
    # and ``MachineOverlay`` (internal/config/guardrail_profile_priority.go).
    priority: int = 0
    machine_overlay: str = ""


@dataclass
class SecretFlowLabelSets:
    credentials: bool = True
    extra_path_globs: list[str] = field(default_factory=list)
    extra_secret_patterns: list[str] = field(default_factory=list)


@dataclass
class SecretFlowSinkAction:
    default: str = "alert"  # the default pack never blocks
    strict: str = "block"  # a managed install follows its pack


@dataclass
class SecretFlowMemory:
    max_labeled_paths: int = 512
    max_value_digests: int = 256


@dataclass
class SecretFlowConfig:
    """guardrail.secret_flow: Secret flow tracking settings. The live/shadow
    switch is guardrail.cascade.lanes.secret_flow; these are the feature's own
    settings. Mirrors internal/config.SecretFlowConfig."""

    label_sets: SecretFlowLabelSets = field(default_factory=SecretFlowLabelSets)
    sink_action: SecretFlowSinkAction = field(default_factory=SecretFlowSinkAction)
    reencodings: bool = True
    memory: SecretFlowMemory = field(default_factory=SecretFlowMemory)
    destination_allowlist: list[str] = field(default_factory=list)


@dataclass
class CodeASTLanguagesConfig:
    """guardrail.code_ast.languages: ``None`` is unset, which is on.
    ``javascript`` covers TypeScript and TSX."""

    python: bool | None = None
    javascript: bool | None = None
    perl: bool | None = None
    ruby: bool | None = None
    powershell: bool | None = None


@dataclass
class CodeASTConfig:
    """guardrail.code_ast: the code syntax-tree lane's settings. The switch is
    guardrail.cascade.lanes.code_ast. Mirrors internal/config.CodeASTConfig."""

    languages: CodeASTLanguagesConfig = field(default_factory=CodeASTLanguagesConfig)


@dataclass
class GuardrailConfig:
    enabled: bool = False
    mode: str = "observe"  # observe | action
    scanner_mode: str = "both"  # local | remote | both
    host: str = "localhost"  # host where guardrail proxy is reachable (bridge IP in sandbox mode)
    port: int = 4000
    # LLM overrides the top-level ``llm:`` block for the guardrail
    # upstream (the model DefenseClaw proxies client traffic to).
    # Prefer ``Config.resolve_llm("guardrail")``.
    llm: LLMConfig = field(default_factory=LLMConfig)
    # DEPRECATED (v<5): migrated into ``llm`` at load time. Kept for
    # pre-v5 round-tripping only — new writers should emit ``llm:``.
    model: str = ""  # upstream model, e.g. "anthropic/claude-opus-4-5"
    model_name: str = ""  # alias exposed to OpenClaw, e.g. "claude-opus"
    api_key_env: str = ""  # env var holding the API key, e.g. "ANTHROPIC_API_KEY"
    api_base: str = ""  # base URL override for Azure, custom endpoints
    allow_private_upstreams: list[str] = field(default_factory=list)
    # OriginalModel is NOT a secret-bearing LLM config field — it just
    # records the upstream model name the client sees rewritten onto
    # outgoing requests (Bifrost model-routing). Orthogonal to ``llm``.
    original_model: str = ""  # original OpenClaw model (for revert)
    block_message: str = ""  # custom message shown when a request is blocked (empty = default)
    judge: JudgeConfig = field(default_factory=JudgeConfig)
    detection_strategy: str = "regex_judge"  # regex_only | regex_judge | judge_first
    detection_strategy_prompt: str = ""  # per-direction override
    detection_strategy_completion: str = ""  # per-direction override
    detection_strategy_tool_result: str = ""  # optional semantic mode for the tool-response endpoint
    detection_strategy_tool_call: str = ""  # per-direction override
    semantic_tool_result_threshold: float | None = None
    effects_rules_tier: str = "restricted"  # restricted | full (effect block scope)
    secret_flow: SecretFlowConfig = field(default_factory=SecretFlowConfig)  # Secret flow tracking
    code_ast: CodeASTConfig = field(default_factory=CodeASTConfig)  # code syntax-tree lane
    # Run full judge classification on content with no regex signal
    # (regex_judge mode). Flipped from False to True in the
    # multi-provider-adapters PR: pure-regex triage misses enough
    # semantic jailbreaks (e.g. "/ etc / passwd" whitespace evasion,
    # "passswd" typo variants) that judge_sweep defaulting off was
    # the dominant false-negative source in internal red-team runs.
    # Operators who care about latency over recall can still set
    # `judge_sweep: false` explicitly and the loader will honor it
    # (the YAML parser below uses .get(key, <default>) so the presence
    # of the key wins, and an explicit `false` round-trips as False).
    judge_sweep: bool = True
    # config_version 9: built-in pack name or a custom_packs key, the custom
    # packs pinned by digest, and the in-memory rule customisation.
    rule_pack: str = ""
    custom_packs: dict[str, CustomRulePack] = field(default_factory=dict)
    rules: GuardrailRulesConfig = field(default_factory=GuardrailRulesConfig)
    cisco_trust_level: str = ""  # full | advisory | none ("" = full)
    # The organization's own domains: a download from a host equal to or
    # under one does not start the download-then-execute alert (#1390).
    # Mirrors ``GuardrailConfig.InternalDomains`` in internal/config/config.go.
    internal_domains: list[str] = field(default_factory=list)
    # guardrail.cascade: what each layer of the cascade does with its outcome,
    # the unknown tier, lane switches, the Rego policy and admin locks. Kept as
    # written; the gateway validates and resolves it (internal/config/cascade.go,
    # `defenseclaw guardrail cascade explain`).
    cascade: dict[str, Any] = field(default_factory=dict)
    # Lowest severity a tool call is blocked / alerted at (``CRITICAL``
    # | ``HIGH`` | ``MEDIUM`` | ``LOW``). Empty keeps the rule pack's
    # profile levels (strict: MEDIUM / LOW, permissive: CRITICAL / HIGH,
    # otherwise CRITICAL / MEDIUM). A connector's own value in
    # ``connectors`` wins over these. Mirrors ``GuardrailConfig.BlockAt`` /
    # ``AlertAt`` in internal/config/config.go.
    block_at: str = ""
    alert_at: str = ""
    connector: str = ""  # empty => fall back to claw.mode; otherwise a registered connector name
    hilt: HILTConfig = field(default_factory=HILTConfig)
    # ``hook_fail_mode`` is the operator-chosen failure behavior for every
    # generated hook (codex-hook, claude-code-hook, inspect-*). It covers
    # transport, missing-token/authentication, and invalid-response failures.
    # Two values are supported:
    #
    #   - ``"closed"`` (default, safer): connection failures, timeouts,
    #     5xx/4xx responses, missing authentication, malformed JSON, or a
    #     missing action BLOCK the event where the connector has a block shape.
    #     CodeGuard rule codeguard-0-authorization-access-control:
    #     deny by default.
    #
    #   - ``"open"``: those failures ALLOW the event with a stderr warning and
    #     a record in
    #     ``$DEFENSECLAW_HOME/logs/hook-failures.jsonl``. Choose when
    #     a brief observability gap is preferable to bricking the
    #     agent on a gateway hiccup.
    #
    # Backwards compat: existing v3 installs are pinned to ``"open"``
    # by ``_migrate_0_4_0_seed_hook_fail_mode`` so the flip is a
    # NEW-INSTALL-ONLY behavior change.
    #
    # Secure Client exception: a config that resolves to the Secure Client profile
    # and leaves ``hook_fail_mode`` unset loads as ``"open"``, and its
    # delivery fail mode is independent of the guardrail mode; an explicit
    # ``"closed"`` is always kept. See ``_apply_secure_client_hook_fail_default``.
    # An explicit value always wins, on a managed computer too, where the
    # administrator's config sets it.
    #
    # ``DEFENSECLAW_STRICT_AVAILABILITY=1`` additionally forces transport and
    # missing-token failures closed. Mirrors ``GuardrailConfig.HookFailMode``
    # in internal/config/config.go.
    # An empty constructor value means no operator choice. __post_init__ keeps
    # the historical public value while recording whether a choice was made.
    hook_fail_mode: str = ""
    # ``llm_role`` is the operator's answer to "should DefenseClaw's
    # LLM be used only as a judge, or also as the agent's upstream?".
    # One of:
    #   * ""               — legacy / unset; treat like ``judge_only``
    #                        on hook connectors and like
    #                        ``judge_and_agent`` on proxy connectors
    #                        based on the resolved connector kind.
    #   * "judge_only"     — DefenseClaw's LLM is used only by the
    #                        judge; the agent keeps its own LLM
    #                        config. Mandatory shape for hook
    #                        connectors (codex/claudecode/hermes/...);
    #                        opt-in for proxy connectors.
    #   * "judge_and_agent" — Proxy connectors only. DefenseClaw is
    #                        the agent's LLM router AND runs the
    #                        judge with the same key.
    # Used by the wizard to remember the operator's choice across
    # reruns so reconfigure flows don't re-prompt.
    llm_role: str = ""
    # Per-connector guardrail overrides keyed by connector name
    # (hook-based connectors only). Empty/absent preserves the legacy
    # single-connector behavior driven by the singular ``connector``
    # field. Mirrors ``GuardrailConfig.Connectors`` in
    # ``internal/config/config.go``; resolution goes through the
    # ``effective_*`` methods, never by reading the map directly.
    connectors: dict[str, PerConnectorGuardrailConfig] = field(default_factory=dict)
    # Identity-based guardrail profiles. Mirror ``GuardrailConfig.Profiles``,
    # ``ProfileAssignments`` and ``DefaultProfile`` in
    # ``internal/config/config.go``; all empty by default, which keeps the
    # guardrail.* behaviour. The gateway validates them and rejects them
    # under the Secure Client integration.
    profiles: dict[str, GuardrailProfile] = field(default_factory=dict)
    profile_assignments: list[GuardrailProfileAssignment] = field(default_factory=list)
    default_profile: str = ""
    # ``guardrail.profile_selection``: "" and ``strictest`` (the default) or
    # ``priority``. Mirrors ``GuardrailConfig.ProfileSelection``; "" is
    # written as nothing, so configs that never set it stay byte-identical.
    profile_selection: str = ""

    def effective_profile_selection(self) -> str:
        """``guardrail.profile_selection`` with the default for an unset value."""
        value = (self.profile_selection or "").strip().lower()
        return "priority" if value == "priority" else "strictest"

    def _connector_override(self, connector: str) -> PerConnectorGuardrailConfig | None:
        """Return the override block for ``connector`` if configured.

        An empty connector name or empty map yields ``None`` so callers
        uniformly fall through to the global value. Lookup is
        connector-name-insensitive: an exact key hit is the fast path,
        otherwise keys are compared after ``connector_paths.normalize`` so
        a request for the canonical name (e.g. ``"claudecode"``) resolves an
        override written with different case or a hyphen/underscore alias
        (e.g. ``"Claude-Code"``, ``"claude_code"``). Mirrors
        ``GuardrailConfig.connectorOverride`` in Go.
        """
        key = self._connector_override_key(connector)
        return self.connectors[key] if key is not None else None

    def _connector_override_key(self, connector: str) -> str | None:
        """The key ``connectors`` holds ``connector``'s override under, as
        saved (an alias spelling stays the alias), so a reported source names
        a key that exists in config.yaml."""
        if not connector or not self.connectors:
            return None
        if self.connectors.get(connector) is not None:
            return connector
        want = connector_paths.normalize(connector)
        for name, entry in self.connectors.items():
            if entry is not None and connector_paths.normalize(name) == want:
                return name
        return None

    def effective_mode(self, connector: str = "") -> str:
        """Per-connector override > global mode > ``"observe"``."""
        pc = self._connector_override(connector)
        if pc is not None and pc.mode.strip():
            return pc.mode.strip()
        if self.mode.strip():
            return self.mode.strip()
        return "observe"

    def effective_enabled(self, connector: str = "") -> bool:
        """Per-connector on/off resolver — mirrors Go ``EffectiveEnabled``.

        Defaults to ``True``: an absent override, or an override whose
        ``enabled`` field is ``None`` (unset), resolves to enabled, so
        single-connector installs and any connector never explicitly
        disabled keep running. Only an explicit ``enabled: false`` returns
        ``False`` — the signal the Go boot loop uses to drop the connector
        from the active set (triggering teardown) and the hook gates use to
        short-circuit it to allow-without-scan.
        """
        pc = self._connector_override(connector)
        if pc is not None and pc.enabled is not None:
            return pc.enabled
        return True

    def effective_hilt(self, connector: str = "") -> HILTConfig:
        """Per-connector hilt block (when present) fully replaces global."""
        pc = self._connector_override(connector)
        if pc is not None and pc.hilt is not None:
            return pc.hilt
        return self.hilt

    def __post_init__(self) -> None:
        supplied = bool(self.hook_fail_mode.strip())
        if not supplied:
            object.__setattr__(self, "hook_fail_mode", "closed")
        object.__setattr__(self, "_hook_fail_mode_saved", supplied)
        object.__setattr__(self, "_hook_fail_mode_track", True)

    def __setattr__(self, name: str, value: Any) -> None:
        object.__setattr__(self, name, value)
        if name == "hook_fail_mode" and getattr(self, "_hook_fail_mode_track", False):
            object.__setattr__(self, "_hook_fail_mode_saved", bool(str(value or "").strip()))

    def effective_hook_fail_mode(self, connector: str = "") -> str:
        """Resolve hook failure behavior for this deployment profile.

        The value of :meth:`hook_fail_mode_resolution`, the one place every
        reader (config get, init, doctor, status, the hooks) takes it from.
        """
        return self.hook_fail_mode_resolution(connector)[0]

    def hook_fail_mode_resolution(self, connector: str = "") -> tuple[str, str]:
        """Resolve hook failure behavior and name where it comes from.

        Mirrors Go ``Config.EffectiveHookFailModeForConnector``:

        - a managed config (Secure Client or the standalone profile,
          :meth:`Config.managed_outside_secure_client`) resolves
          automatic-protection posture (for connectors outside manual setup)
          > explicit connector posture > global, independent of the guardrail
          mode; an explicit value always wins (the administrator's config
          sets it), and an unset one is closed on the standalone profile;
        - a Secure Client config is always ``open``: its hooks never fail
          closed, so a saved ``closed`` is not honored there;
        - a per-user host reports its gateway-outage mode: an explicitly saved
          ``hook_fail_mode`` wins; otherwise the connector's policy tier
          (Go ``config.HookOutageFailMode``, owner decision 2026-10-23) is
          ``closed`` for strict and ``open`` for default and permissive. Every failure that is
          not an outage (an answer the gateway gave, a malformed or partial
          one, a missing token, the install window) blocks in every tier.

        The source is ``secure-client`` on a Secure Client config,
        ``config:<key>`` for a saved value, ``managed-default`` for an unset
        one on the standalone profile, and ``pack-default:<tier>`` for an
        unset per-user one.
        """
        owner = getattr(self, "_owner", None)
        cfg = owner() if callable(owner) else None
        owned = cfg is not None and getattr(cfg, "guardrail", None) is self
        standalone = owned and cfg.managed_outside_secure_client()
        if not standalone and self.secure_client_hook_fail_modes():
            # Secure Client hooks never fail closed (Go
            # effectiveHookFailModeForConnector).
            return "open", "secure-client"
        name = connector_paths.normalize(connector)
        # The global key (no connector) is no automatic-protection connector:
        # only a named connector outside the active set takes that overlay.
        if owned and name:
            application = cfg.application_protection
            if application.enabled and name not in cfg.active_connectors():
                saved = application._connector_override_key(connector)
                overlay = application.connectors[saved].guardrail if saved is not None else application.guardrail
                if overlay.hook_fail_mode.strip():
                    key = (
                        f"application_protection.connectors.{saved}.guardrail.hook_fail_mode"
                        if saved is not None
                        else "application_protection.guardrail.hook_fail_mode"
                    )
                    return _normalize_hook_fail_mode(overlay.hook_fail_mode), f"config:{key}"
        saved = self._connector_override_key(connector)
        if saved is not None and self.connectors[saved].hook_fail_mode.strip():
            return (
                _normalize_hook_fail_mode(self.connectors[saved].hook_fail_mode),
                f"config:guardrail.connectors.{saved}.hook_fail_mode",
            )
        if getattr(self, "_hook_fail_mode_saved", False) and self.hook_fail_mode.strip():
            return _normalize_hook_fail_mode(self.hook_fail_mode), "config:guardrail.hook_fail_mode"
        if standalone:
            return "closed", "managed-default"
        tier = self.hook_policy_tier(connector)
        return ("closed" if tier == "strict" else "open"), f"pack-default:{tier}"

    def effective_hook_outage_fail_mode(self, connector: str = "") -> str:
        """What ``connector``'s hooks do while the gateway is down.

        Mirrors Go ``Config.EffectiveHookOutageFailModeForConnector``: the
        mode the current hooks, the OpenCode/Amp plugins and the shell helper
        decide at call time, and the one Doctor, Status and the fail-mode
        setter's runtime check read for them (GAP-1354, GAP-1730).
        :meth:`effective_hook_fail_mode` already resolves it (a managed mode,
        an explicit saved mode, else the connector's policy tier).

        OpenClaw plugin tool inspection and model requests are in-process:
        a strict policy stays closed even when an older saved hook setting says
        open, on a host that is not managed (the Go rule in
        ``EffectiveHookOutageFailModeForConnector``).
        """
        mode, source = self.hook_fail_mode_resolution(connector)
        if (
            mode == "open"
            and source.startswith("config:")
            and connector_paths.normalize(connector) == "openclaw"
            and not self._managed_outage_install()
            and self.hook_policy_tier(connector) == "strict"
        ):
            return "closed"
        return mode

    def _managed_outage_install(self) -> bool:
        """Whether the outage mode is the administrator's, not the policy tier's (Go managed.IsManagedEnterprise)."""
        owner = getattr(self, "_owner", None)
        cfg = owner() if callable(owner) else None
        if cfg is not None and getattr(cfg, "guardrail", None) is self:
            if str(getattr(cfg, "deployment_mode", "") or "").strip().lower() == "managed_enterprise":
                return True
            if cfg.managed_outside_secure_client():
                return True
        return self.secure_client_hook_fail_modes()

    def hook_policy_tier(self, connector: str = "") -> str:
        """The connector's policy tier: its rule pack's posture (strict, default or permissive).

        Mirrors Go ``Config.HookPolicyTierForConnector``: the pack manifest's
        posture, else the pack folder's name (``policy_catalog.pack_profile``).
        """
        from defenseclaw import policy_catalog

        name = self.effective_rule_pack(connector)
        owner = getattr(self, "_owner", None)
        cfg = owner() if callable(owner) else None
        if cfg is None or getattr(cfg, "guardrail", None) is not self:
            from types import SimpleNamespace

            cfg = SimpleNamespace(guardrail=self, policy_dir="", data_dir="")
        if name in (getattr(self, "custom_packs", None) or {}):
            problem, verified = policy_catalog.custom_pack_check(cfg, name)
            if problem or not verified:
                # A broken custom_packs entry is a config error, whatever its
                # name: its selection loads the built-in fallback, and no pack
                # posture it claims can open an outage (Go:
                # brokenCustomRulePackSelected). A pack the Go loader has not
                # vouched for grants no posture either (Go: a standalone
                # selection without the loader stays strict).
                return "strict"
        if name in {"default", "strict", "permissive"} and name not in (getattr(self, "custom_packs", None) or {}):
            # A built-in pack's tier is its name, also where its folder is not
            # installed (Go: a built-in name without a manifest posture).
            return name
        try:
            return policy_catalog.pack_profile(self.effective_rule_pack_dir(connector))
        except Exception:  # noqa: BLE001 - an unresolvable pack is the default tier, as in Go
            return "default"

    def secure_client_hook_fail_modes(self) -> bool:
        """Whether this guardrail belongs to a Secure Client config.

        Its hooks never fail closed: every connector is open. :func:`load` sets
        it (:func:`_apply_secure_client_hook_fail_default`); a config built in
        code is not Secure Client.
        """
        return bool(getattr(self, "_secure_client", False))

    def effective_block_message(self, connector: str = "") -> str:
        """Per-connector block message when set, else the global one."""
        pc = self._connector_override(connector)
        if pc is not None and pc.block_message != "":
            return pc.block_message
        return self.block_message

    def effective_rule_pack(self, connector: str = "") -> str:
        """The config_version 9 ``rule_pack`` a connector uses: its own, else the global one ("" = default)."""
        pc = self._connector_override(connector)
        if pc is not None and pc.rule_pack.strip():
            return pc.rule_pack.strip()
        return self.rule_pack.strip()

    def effective_rule_pack_dir(self, connector: str = "") -> str:
        """Directory of the rule pack a connector enforces, "" for the built-in default.

        A connector scope that selects a pack wins over the global one. A scope
        selects its ``rule_pack``: a preset under ``policy_dir`` or a
        ``guardrail.custom_packs`` key (``policy_catalog.configured_pack_dir``).
        """
        from types import SimpleNamespace

        from defenseclaw import policy_catalog

        owner = getattr(self, "_owner", None)
        cfg = owner() if callable(owner) else None
        if cfg is None or getattr(cfg, "guardrail", None) is not self:
            # A guardrail block built on its own: presets resolve to the bundled copy.
            cfg = SimpleNamespace(guardrail=self, policy_dir="", data_dir="")
        pc = self._connector_override(connector)
        if pc is not None:
            selected = policy_catalog.configured_pack_dir(cfg, pc)
            if selected:
                return selected
        return policy_catalog.configured_pack_dir(cfg, self)

    def effective_block_at(self, connector: str = "") -> str:
        """Tool-call block level: connector value > global value > "".

        Returns the canonical uppercase level, or "" when neither is set
        (the gateway then uses the rule pack's profile level). Mirrors
        ``GuardrailConfig.EffectiveBlockAt`` in Go.
        """
        return self._effective_level("block_at", connector)

    def effective_alert_at(self, connector: str = "") -> str:
        """Tool-call alert level, resolved like :meth:`effective_block_at`.

        The gateway never alerts above the block level (anything that blocks
        also alerts); that clamp is applied where the levels are combined
        (``policy_catalog.resolve_levels``), not here.
        """
        return self._effective_level("alert_at", connector)

    def _effective_level(self, field_name: str, connector: str) -> str:
        pc = self._connector_override(connector)
        if pc is not None:
            own = normalize_guardrail_level(getattr(pc, field_name, ""))
            if own in GUARDRAIL_LEVELS:
                return own
        value = normalize_guardrail_level(getattr(self, field_name, ""))
        return value if value in GUARDRAIL_LEVELS else ""

    def validate(self) -> None:
        """Validate guardrail VALUE invariants (connectors map + the level fields).

        Leaf check mirroring ``GuardrailConfig.Validate`` in Go over the
        NEW ``guardrail.connectors`` map: inspects each override's enum
        values (mode, hook_fail_mode, hilt.min_severity, block_at,
        alert_at) and rejects empty connector names. Of the global fields it
        checks only ``block_at`` / ``alert_at``, which are new; the rest
        predate multi-connector support and were never gated by ``load()``,
        so checking them here could reject configs that load fine today.
        Never touches the connector registry; the hook-membership guard
        lives in the gateway boot loop. Raises :class:`ValueError` with a
        named message on the first violation.
        """
        from defenseclaw.observability.v8_config import validate_judge_extra_body

        validate_judge_extra_body(self.judge.extra_body, "config.yaml")
        scope = (self.judge.intent_scope or "").strip().lower()
        if scope not in ("", "shadow", "off"):
            # Same refusal as the gateway loader (JudgeConfig.ValidateIntentScope):
            # the task-scope lane is shadow-only.
            if scope == "alert":
                raise ValueError(
                    "guardrail.judge.intent_scope: 'alert' is not available: the task-scope lane "
                    "is shadow-only; use shadow or off"
                )
            raise ValueError(f"guardrail.judge.intent_scope: unknown value {self.judge.intent_scope!r} (shadow or off)")
        _validate_guardrail_level("guardrail.block_at", self.block_at)
        _validate_guardrail_level("guardrail.alert_at", self.alert_at)
        seen: dict[str, str] = {}
        for name in sorted(self.connectors):
            if not name.strip():
                raise ValueError("guardrail.connectors: empty connector name is not allowed")
            # Reject two distinct keys that canonicalize to the same connector
            # (e.g. "claude-code" + "claudecode").
            # connector_override()/active_connectors() resolve keys through
            # connector_paths.normalize, so a duplicate would make per-connector
            # lookups and the active-connector roster ambiguous. Mirrors the Go
            # GuardrailConfig.Validate duplicate-key guard.
            norm = connector_paths.normalize(name)
            if norm in seen:
                raise ValueError(
                    f"guardrail.connectors: {seen[norm]!r} and {name!r} refer to "
                    f"the same connector {norm!r}; keep only one"
                )
            seen[norm] = name
            pc = self.connectors[name]
            try:
                _validate_guardrail_mode(pc.mode)
                _validate_guardrail_hook_fail_mode(pc.hook_fail_mode)
                if pc.hilt is not None:
                    _validate_guardrail_min_severity(pc.hilt.min_severity)
                _validate_guardrail_level("block_at", pc.block_at)
                _validate_guardrail_level("alert_at", pc.alert_at)
            except ValueError as exc:
                raise ValueError(f"guardrail.connectors[{name!r}]: {exc}") from exc


_GUARDRAIL_PROFILE_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
_AGENT_IDENTITY_RE = re.compile(r"^agt-[0-9a-f]{16}$")
_PROFILE_FORBIDDEN_KEY = (
    "is not allowed in a guardrail profile (it is baked into the installed hooks); "
    "set it on guardrail or guardrail.connectors instead"
)


def validate_guardrail_profiles(gc: GuardrailConfig) -> None:
    """Validate ``guardrail.profiles`` / ``profile_assignments`` / ``default_profile``.

    Mirrors ``GuardrailConfig.validateProfiles`` in
    ``internal/config/guardrail_profiles.go`` message for message. The
    Secure Client rejection stays with the gateway, which knows the
    deployment profile. Raises :class:`ValueError` on the first violation.
    """
    if not (gc.profiles or gc.profile_assignments or (gc.default_profile or "").strip()):
        return
    for name in sorted(gc.profiles):
        if not _GUARDRAIL_PROFILE_NAME_RE.match(name):
            raise ValueError(
                f"guardrail.profiles: invalid profile name {name!r} "
                "(want lowercase letters, digits, '-' or '_', at most 64)"
            )
        try:
            _validate_guardrail_profile(gc.profiles[name])
        except ValueError as exc:
            raise ValueError(f"guardrail.profiles[{name!r}]: {exc}") from exc
    for i, assignment in enumerate(gc.profile_assignments):
        if assignment.profile not in gc.profiles:
            raise ValueError(f"guardrail.profile_assignments[{i}]: unknown profile {assignment.profile!r}")
        match = assignment.match
        substrate = match.substrate
        has_substrate = substrate is not None and bool(
            substrate.atespaces or substrate.templates or substrate.workloads
        )
        if not (match.groups or match.users or match.connectors or match.agents or has_substrate):
            raise ValueError(
                f"guardrail.profile_assignments[{i}]: match needs at least one of groups, users, "
                "connectors, agents or substrate; use guardrail.default_profile for everyone else"
            )
        for agent in match.agents:
            if not _AGENT_IDENTITY_RE.match(agent):
                raise ValueError(
                    f"guardrail.profile_assignments[{i}].match.agents: {agent!r} is not an agent "
                    "identity (want agt- followed by 16 hex digits)"
                )
    default = (gc.default_profile or "").strip()
    if default and default not in gc.profiles:
        raise ValueError(f"guardrail.default_profile: unknown profile {default!r}")


def validate_profile_selection(gc: GuardrailConfig) -> None:
    """Validate ``guardrail.profile_selection`` and each profile's
    ``priority`` and ``machine_overlay``.

    Mirrors ``Config.validateProfileSelection`` in
    ``internal/config/guardrail_profile_priority.go`` message for message.
    The Secure Client refusal and the check that ``machine_overlay`` names an
    ``enterprise.owner_selection.overlays`` key stay with the gateway, which
    reads the enterprise block Python does not model.
    """
    selection = (gc.profile_selection or "").strip()
    if selection not in ("", "strictest", "priority"):
        raise ValueError(f"guardrail.profile_selection: {_go_quote(gc.profile_selection)} is not strictest or priority")
    priority = selection == "priority"
    default = (gc.default_profile or "").strip()
    ranked: dict[int, str] = {}
    for name in sorted(gc.profiles):
        profile = gc.profiles[name]
        path = f"guardrail.profiles[{_go_quote(name)}]"
        rank = profile.priority
        if isinstance(rank, bool) or not isinstance(rank, int):
            raise ValueError(f"{path}.priority: want an integer")
        if rank < 0:
            raise ValueError(f"{path}.priority: {rank} is below 1")
        if rank > 1024:
            raise ValueError(f"{path}.priority: {rank} is above 1024")
        if rank > 0:
            if rank in ranked:
                raise ValueError(
                    f"{path}.priority: {rank} is also the priority of profile {_go_quote(ranked[rank])}; "
                    "every profile needs its own priority"
                )
            ranked[rank] = name
        if priority and name == default and rank:
            raise ValueError(
                f"{path}.priority: the default profile ranks below every other profile and takes no priority; remove it"
            )
        if priority and name != default and not rank:
            raise ValueError(
                f"{path}.priority: guardrail.profile_selection is priority, so every profile except the default "
                "profile needs a priority (1 is the highest)"
            )
        if not (profile.machine_overlay or "").strip():
            continue
        if not priority:
            raise ValueError(
                f"{path}.machine_overlay: needs guardrail.profile_selection: priority "
                "(the machine owner is the highest-priority profile)"
            )
        if name == default:
            raise ValueError(
                f"{path}.machine_overlay: the default profile's machine settings are config.yaml's own; remove it"
            )



# --- Sandbox floors ---------------------------------------------------------
#
# sandbox.admin is the organization floor and guardrail.profiles.<p>.sandbox
# tightens it (Go TightenSandboxAdmin). validate_sandbox_floors mirrors the Go
# loader's refusals of the managed floor keys message for message (the shared
# corpus internal/config/testdata/sandbox_floor_cases.yaml pins both). It reads
# the raw document so an explicit empty list stays apart from an unset key.
#
# Python reports the first refusal where Go joins every refusal of a section;
# the corpus checks that Go's text contains Python's. The managed pack location
# and strictness checks need the gateway's installed policy directory and are
# performed by the Go loader before a managed config takes effect.

_SANDBOX_INTERSECT_LISTS = ("required_for", "allowed_credentials", "allowed_harnesses", "egress_allow_only")
_SANDBOX_CREDENTIAL_RE = re.compile(r"^(none|[a-z0-9][a-z0-9_-]{0,63})$")
_SANDBOX_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_SANDBOX_PACK_DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
_SANDBOX_HOST_LABEL_RE = re.compile(r"^[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?$")
_SANDBOX_LOCKABLE_KEYS = (
    "mcp.host_ports", "mcp.import", "pack", "profile", "resources", "workdir.mode", "workdir.unmask", "yolo"
)
_SANDBOX_DAYS_RE = re.compile(r"^([0-9]{1,6})d$")
_GO_DURATION_RE = re.compile(r"^(?:(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:ns|us|\u00b5s|\u03bcs|ms|s|m|h))+$")
_GO_DURATION_PART_RE = re.compile(r"([0-9]*(?:\.[0-9]*)?)(ns|us|\u00b5s|\u03bcs|ms|s|m|h)")
_GO_DURATION_UNIT_NS = {
    "ns": 1,
    "us": 1_000,
    "\u00b5s": 1_000,
    "\u03bcs": 1_000,
    "ms": 1_000_000,
    "s": 1_000_000_000,
    "m": 60 * 1_000_000_000,
    "h": 3600 * 1_000_000_000,
}
_SANDBOX_SECURE_CLIENT_PROFILES = (
    "guardrail.profiles, guardrail.profile_assignments and guardrail.default_profile are not supported with "
    "the Secure Client integration"
)


def _sandbox_floor_duration_ns(value: str) -> int | None:
    """Nanoseconds of a floor duration (a Go duration or Nd), or None."""
    from fractions import Fraction

    v = value.strip()
    days = _SANDBOX_DAYS_RE.match(v)
    if days:
        return int(days.group(1)) * 24 * 3600 * 1_000_000_000
    if v == "0":
        return 0
    if not _GO_DURATION_RE.match(v):
        return None
    total = Fraction(0)
    for number, unit in _GO_DURATION_PART_RE.findall(v):
        total += Fraction(number) * _GO_DURATION_UNIT_NS[unit]
    return int(total)


def _sandbox_duration_error(field_name: str, value: Any, minimum_ns: int, minimum: str, example: str) -> str | None:
    if value in (None, ""):
        return None
    ns = _sandbox_floor_duration_ns(str(value))
    if ns is None:
        return f"{field_name} {_go_quote(value)} must be a duration such as {example}"
    if ns < minimum_ns:
        return f"{field_name} {_go_quote(value)} must be at least {minimum}"
    return None


def _go_quote(value: Any) -> str:
    """Go's %q of a plain string (the names these messages quote)."""
    return json.dumps(str(value), ensure_ascii=False)


def _sandbox_enum_error(field_name: str, value: Any, *allowed: str) -> str | None:
    # Any letter case, as the Go loader folds it (GAP-0691, #1226).
    if value in (None, "") or (isinstance(value, str) and value.lower() in allowed):
        return None
    return f"{field_name} {_go_quote(value)} must be one of {', '.join(allowed)}"


def _sandbox_section_error(section: Mapping[str, Any], prefix: str) -> str | None:
    """The first refusal of a floor section (Go validateAs), or None."""
    pin = section.get("required_pack_digest") or ""
    if pin:
        if not _SANDBOX_PACK_DIGEST_RE.fullmatch(str(pin)):
            return f"{prefix}.required_pack_digest {_go_quote(pin)} must be sha256:<64 lowercase hex digits>"
        if not str(section.get("required_pack") or "").strip():
            return f"{prefix}.required_pack_digest needs {prefix}.required_pack"
    error = _sandbox_enum_error(f"{prefix}.min_profile", section.get("min_profile"), "open", "balanced", "strict")
    if error:
        return error
    for index, name in enumerate(section.get("allowed_harnesses") or []):
        if not _SANDBOX_NAME_RE.fullmatch(str(name).strip()):
            return f"{prefix}.allowed_harnesses[{index}]: invalid name {_go_quote(name)}"
    for key in ("egress_block", "egress_allow_only"):
        for index, pattern in enumerate(section.get(key) or []):
            error = _sandbox_egress_pattern_error(str(pattern))
            if error:
                return f"{prefix}.{key}[{index}]: {error}"
    for index, pattern in enumerate(section.get("require_copy_for") or []):
        p = str(pattern).strip()
        if not p:
            return f"{prefix}.require_copy_for[{index}]: pattern is empty"
        if "\x00" in p:
            return f"{prefix}.require_copy_for[{index}]: pattern contains a NUL byte"
        if not (
            p.startswith("/") or p == "~" or p.startswith("~/") or p == "**" or p.startswith("**/")
            or re.match(r"^[A-Za-z]:[/\\]", p)
        ):
            return (
                f"{prefix}.require_copy_for[{index}]: {_go_quote(pattern)} must be an absolute path glob "
                'or start with "~/"; a relative pattern would never match'
            )
        for segment in p.split("/"):
            if _sandbox_bad_glob_segment(segment):
                return (
                    f"{prefix}.require_copy_for[{index}]: {_go_quote(pattern)} "
                    f"has a malformed glob segment {_go_quote(segment)}"
                )
    resources = section.get("max_resources") or {}
    if isinstance(resources, Mapping):
        cpu = str(resources.get("cpu") or "").strip()
        if cpu:
            if not re.fullmatch(r"(?:[0-9]{1,6}(?:\.[0-9]{1,3})?|[0-9]{1,9}m)", cpu):
                return (
                    f"{prefix}.max_resources.cpu {_go_quote(cpu)} "
                    'must be cores ("2", "1.5") or millicores ("500m")'
                )
            if not any(ch in "123456789" for ch in cpu):
                return f"{prefix}.max_resources.cpu {_go_quote(cpu)} must be positive"
        memory = str(resources.get("memory") or "").strip()
        if memory:
            match = re.fullmatch(r"([0-9]{1,15})(Ki|Mi|Gi|Ti|k|K|M|G|T)?", memory)
            if match is None:
                return (
                    f"{prefix}.max_resources.memory {_go_quote(memory)} "
                    "must be bytes with an optional Ki/Mi/Gi/Ti or k/M/G/T suffix"
                )
            if int(match.group(1)) == 0:
                return f"{prefix}.max_resources.memory {_go_quote(memory)} must be positive"
            multiplier = {"": 1, "k": 1000, "K": 1000, "M": 1000**2, "G": 1000**3, "T": 1000**4,
                          "Ki": 1024, "Mi": 1024**2, "Gi": 1024**3, "Ti": 1024**4}[match.group(2) or ""]
            if int(match.group(1)) > (2**63 - 1) // multiplier:
                return f"{prefix}.max_resources.memory {_go_quote(memory)} is out of range"
    for index, key in enumerate(section.get("locked") or []):
        if str(key).strip() not in _SANDBOX_LOCKABLE_KEYS:
            return (
                f"{prefix}.locked[{index}]: {_go_quote(key)} is not a lockable key "
                f"(want one of {', '.join(_SANDBOX_LOCKABLE_KEYS)})"
            )
    for key in _SANDBOX_INTERSECT_LISTS:
        if isinstance(section.get(key), list) and not section[key]:
            return f"{prefix}.{key}: an empty list is refused; leave the key out for no constraint"
    for key, allowed in (
        ("when_unavailable", ("refuse", "alert")),
        ("user_approvals", ("none", "session")),
        ("on_silence", ("stop", "alert")),
        ("foreign_sandboxes", ("stop", "alert")),
        ("driver_fallback", ("docker", "none")),
    ):
        error = _sandbox_enum_error(f"{prefix}.{key}", section.get(key), *allowed)
        if error:
            return error
    required_for = section.get("required_for") if isinstance(section.get("required_for"), list) else []
    for index, name in enumerate(required_for):
        if not _SANDBOX_NAME_RE.match(str(name).strip()):
            return f"{prefix}.required_for[{index}]: invalid name {_go_quote(name)}"
        if connector_paths.normalize(str(name)) not in connector_paths.KNOWN_CONNECTORS:
            return f"{prefix}.required_for[{index}]: {_go_quote(name)} is not a known connector"
    credentials = section.get("allowed_credentials") if isinstance(section.get("allowed_credentials"), list) else []
    if len(credentials) > 64:
        return f"{prefix}.allowed_credentials: at most 64 entries"
    for index, name in enumerate(credentials):
        if not isinstance(name, str) or not _SANDBOX_CREDENTIAL_RE.match(name):
            return (
                f"{prefix}.allowed_credentials[{index}]: {_go_quote(name)} must be none or a provider name "
                '(lowercase letters, digits, "_" and "-")'
            )
    if len(credentials) > 1 and "none" in credentials:
        return f"{prefix}.allowed_credentials: none cannot be combined with other credentials"
    for error in (
        _sandbox_duration_error(
            f"{prefix}.max_silence_after", section.get("max_silence_after"), 60 * 10**9, "1m", "5m"
        ),
        _sandbox_duration_error(
            f"{prefix}.delete_stopped_after", section.get("delete_stopped_after"), 3600 * 10**9, "1h", "12h or 14d"
        ),
    ):
        if error:
            return error
    request_access = section.get("request_access")
    if request_access not in (None, ""):
        text = str(request_access)
        if len(text.encode("utf-8", "surrogatepass")) > 512:
            return f"{prefix}.request_access must be at most 512 bytes"
        if not text.isprintable():
            return f"{prefix}.request_access must be printable text on one line"
    if section.get("allowed") is False and required_for:
        return (
            f"{prefix}: allowed: false contradicts required_for [{', '.join(str(n) for n in required_for)}]: "
            "a required agent could not run anywhere"
        )
    harnesses = section.get("allowed_harnesses")
    if isinstance(harnesses, list):
        outside = _sandbox_connectors_outside(required_for, harnesses)
        if outside:
            return (
                f"{prefix}: required_for [{', '.join(outside)}] is outside allowed_harnesses "
                f"[{', '.join(str(n) for n in harnesses)}]: a required agent could not run anywhere"
            )
    return _sandbox_runtime_keys_error(section, prefix)


_SANDBOX_ACTOR_SECRET_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,252}$")
# The egress ask keys (Go sandbox_ask_keys.go).
_SANDBOX_HOST_PATTERN_RE = re.compile(
    r"^(\*\.)?[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$"
)
_SANDBOX_HTTP_METHOD_RE = re.compile(r"^[A-Z]{3,10}$")
_SANDBOX_URL_RULE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")


def _go_duration_ns(value: str) -> int | None:
    """Nanoseconds of a Go duration (time.ParseDuration without a sign), or None."""
    from fractions import Fraction

    v = value.strip()
    if v == "0":
        return 0
    if not _GO_DURATION_RE.match(v):
        return None
    total = Fraction(0)
    for number, unit in _GO_DURATION_PART_RE.findall(v):
        total += Fraction(number) * _GO_DURATION_UNIT_NS[unit]
    return int(total)


def _sandbox_go_duration_error(
    field_name: str, value: Any, minimum_ns: int, maximum_ns: int, minimum: str, maximum: str, example: str
) -> str | None:
    if value in (None, ""):
        return None
    ns = _go_duration_ns(str(value))
    if ns is None:
        return f"{field_name} {_go_quote(value)} must be a Go duration such as {example}"
    if ns < minimum_ns:
        return f"{field_name} {_go_quote(value)} must be at least {minimum}"
    if maximum_ns and ns > maximum_ns:
        return f"{field_name} {_go_quote(value)} must be at most {maximum}"
    return None


def _sandbox_runtime_keys_error(section: Mapping[str, Any], prefix: str) -> str | None:
    """The first refusal of a section's runtime keys (Go validateRuntimeKeys)."""
    runtimes = section.get("runtimes")
    if isinstance(runtimes, list) and not runtimes:
        return f"{prefix}.runtimes: an empty list is refused; leave the key out for no constraint"
    for index, name in enumerate(runtimes if isinstance(runtimes, list) else []):
        if name not in ("openshell", "box", "substrate"):
            return f"{prefix}.runtimes[{index}]: {_go_quote(name)} must be openshell, box, or substrate"
    for key, allowed in (
        ("sandbox_class", ("gvisor", "microvm")),
        ("unattended_asks", ("deny", "queue")),
        ("git_push", ("allow", "ask", "deny")),
    ):
        error = _sandbox_enum_error(f"{prefix}.{key}", section.get(key), *allowed)
        if error:
            return error
    minute, day = 60 * 10**9, 24 * 3600 * 10**9
    for error in (
        _sandbox_go_duration_error(
            f"{prefix}.idle_suspend_after", section.get("idle_suspend_after"), minute, 0, "1m", "", "30m"
        ),
        _sandbox_go_duration_error(
            f"{prefix}.ask_timeout", section.get("ask_timeout"), minute, day, "1m", "24h0m0s", "30m"
        ),
    ):
        if error:
            return error
    secrets = section.get("actor_secrets")
    if isinstance(secrets, list) and not secrets:
        return f"{prefix}.actor_secrets: an empty list is refused; leave the key out to expose no value"
    secrets = secrets if isinstance(secrets, list) else []
    if len(secrets) > 64:
        return f"{prefix}.actor_secrets: at most 64 entries"
    for index, name in enumerate(secrets):
        if not isinstance(name, str) or not _SANDBOX_ACTOR_SECRET_RE.match(name):
            return (
                f"{prefix}.actor_secrets[{index}]: {_go_quote(name)} "
                'must be a secret key (letters, digits, ".", "_" and "-")'
            )
    return _sandbox_ask_keys_error(section, prefix)


def _sandbox_host_pattern_ok(host: Any) -> bool:
    return isinstance(host, str) and len(host) <= 253 and _SANDBOX_HOST_PATTERN_RE.fullmatch(host) is not None


def _sandbox_path_prefix_ok(path: Any) -> bool:
    """Go sandboxPathPrefixOK: "/"-rooted printable ASCII, no %, ;, \\ or dot segment."""
    if path in (None, ""):
        return True
    if not isinstance(path, str) or not path.startswith("/") or len(path) > 512 or any(c in path for c in "%;\\"):
        return False
    if any(ord(c) < 0x21 or ord(c) > 0x7E for c in path):
        return False
    return not any(seg in (".", "..") for seg in path.split("/"))


def _sandbox_ask_keys_error(section: Mapping[str, Any], prefix: str) -> str | None:
    """The first refusal of a section's ask_hosts and url_rules (Go validateAskKeys)."""
    hosts = section.get("ask_hosts")
    if isinstance(hosts, list) and not hosts:
        return f"{prefix}.ask_hosts: an empty list is refused; leave the key out for no ask"
    hosts = hosts if isinstance(hosts, list) else []
    if len(hosts) > 256:
        return f"{prefix}.ask_hosts: at most 256 entries"
    for index, host in enumerate(hosts):
        if not _sandbox_host_pattern_ok(host):
            return f'{prefix}.ask_hosts[{index}]: {_go_quote(host)} must be a lower-case host name or "*.<host>"'
    rules = section.get("url_rules")
    if isinstance(rules, list) and not rules:
        return f"{prefix}.url_rules: an empty list is refused; leave the key out for no rule"
    rules = rules if isinstance(rules, list) else []
    if len(rules) > 64:
        return f"{prefix}.url_rules: at most 64 entries"
    for index, rule in enumerate(rules):
        p = f"{prefix}.url_rules[{index}]"
        rule = rule if isinstance(rule, Mapping) else {}
        name = rule.get("name") or ""
        if name and (not isinstance(name, str) or not _SANDBOX_URL_RULE_NAME_RE.fullmatch(name)):
            return f'{p}.name {_go_quote(name)} must be letters, digits, ".", "_" and "-" (at most 64)'
        action = rule.get("action") or ""
        if not isinstance(action, str) or action.lower() not in ("deny", "ask"):
            return f"{p}.action {_go_quote(action)} must be one of deny, ask"
        rule_hosts = rule.get("hosts") if isinstance(rule.get("hosts"), list) else []
        if not rule_hosts or len(rule_hosts) > 64:
            return f"{p}.hosts: name one to 64 hosts"
        for j, host in enumerate(rule_hosts):
            if not _sandbox_host_pattern_ok(host):
                return f'{p}.hosts[{j}]: {_go_quote(host)} must be a lower-case host name or "*.<host>"'
        methods = rule.get("methods") if isinstance(rule.get("methods"), list) else []
        for j, method in enumerate(methods):
            if not isinstance(method, str) or not _SANDBOX_HTTP_METHOD_RE.fullmatch(method):
                return f"{p}.methods[{j}]: {_go_quote(method)} must be an HTTP method in capitals such as POST"
        if not _sandbox_path_prefix_ok(rule.get("path_prefix")):
            return (
                f"{p}.path_prefix {_go_quote(rule.get('path_prefix'))} must start with \"/\" "
                "and have no percent sign, semicolon, backslash or dot segment"
            )
    return None


def _sandbox_host_scope_error(admin: Mapping[str, Any]) -> str | None:
    """sandbox.admin refuses the Agent Substrate keys (Go hostScopeError)."""
    for key in _SANDBOX_SUBSTRATE_ONLY_KEYS:
        if admin.get(key) not in (None, ""):
            return (
                f"admin.{key} is an Agent Substrate key; "
                "set it in substrate.admin or a guardrail profile's sandbox section"
            )
    return None


def _sandbox_bad_glob_segment(segment: str) -> bool:
    """Check the malformed character classes and escapes rejected by Go path.Match."""
    def char_at(index: int) -> tuple[str | None, int]:
        if index >= len(segment) or segment[index] in "-]":
            return None, index
        if segment[index] == "\\":
            index += 1
            if index >= len(segment):
                return None, index
        return segment[index], index + 1

    i = 0
    while i < len(segment):
        if segment[i] == "\\":
            i += 2
            if i > len(segment):
                return True
            continue
        if segment[i] != "[":
            i += 1
            continue
        i += 1
        if i < len(segment) and segment[i] == "^":
            i += 1
        count = 0
        while True:
            if i < len(segment) and segment[i] == "]" and count > 0:
                i += 1
                break
            char, i = char_at(i)
            if char is None:
                return True
            if i < len(segment) and segment[i] == "-":
                char, i = char_at(i + 1)
                if char is None:
                    return True
            count += 1
    return False


def _sandbox_egress_pattern_error(pattern: str) -> str | None:
    """Mirror ParseOpenShellEgressPattern's refusal of an invalid host pattern."""
    import ipaddress

    p = pattern.strip().lower()
    if not p:
        return "egress pattern is empty"
    if p == "*":
        return (
            'egress pattern "*" matches every host; '
            "choose the profile instead (open allows by default, strict turns the web off)"
        )
    invalid = f'egress pattern {_go_quote(pattern)} must be a host name, "*.<host>", an IP address or a CIDR prefix'
    wildcard = p.startswith("*.")
    if wildcard:
        p = p[2:]
    elif "*" in p:
        return invalid
    if not wildcard and "/" in p:
        address, sep, bits = p.partition("/")
        if not sep or not re.fullmatch(r"(?:0|[1-9][0-9]{0,2})", bits) or address.startswith("["):
            return invalid
        try:
            addr = ipaddress.ip_address(address)
            if "%" in address or int(bits) > addr.max_prefixlen:
                return invalid
            if getattr(addr, "ipv4_mapped", None) is not None and int(bits) < 96:
                return f"egress pattern {_go_quote(pattern)}: an IPv4-mapped prefix must be at least /96"
            ipaddress.ip_network(p, strict=False)
            return None
        except ValueError:
            return invalid
    if not wildcard:
        try:
            address = p[1:-1] if p.startswith("[") and p.endswith("]") else p
            ipaddress.ip_address(address)
            if "%" in address:
                return f"egress pattern {_go_quote(pattern)}: zoned IPv6 addresses are not destinations"
            return None
        except ValueError:
            pass
    host = p.removesuffix(".")
    labels = host.split(".")
    if len(host) > 253 or not all(_SANDBOX_HOST_LABEL_RE.fullmatch(label) for label in labels):
        return invalid
    if not ("a" <= labels[-1][0] <= "z"):
        return invalid
    return None


def _sandbox_connectors_outside(required: list[Any], allowed: list[Any]) -> list[str]:
    """Go connectorsOutside: the names of required (as written, once each)
    that allowed does not admit by the normalized connector name."""
    admitted = {connector_paths.normalize(str(v)) for v in allowed}
    out: list[str] = []
    seen: set[str] = set()
    for name in required:
        key = connector_paths.normalize(str(name))
        if key not in admitted and key not in seen:
            seen.add(key)
            out.append(str(name))
    return out


def _sandbox_canonical_names(names: list[Any]) -> list[str]:
    """Go canonicalConnectorNames: normalized names, each once, in order."""
    out: list[str] = []
    for name in names:
        key = connector_paths.normalize(str(name))
        if key not in out:
            out.append(key)
    return out


def _sandbox_pack_key(ref: Any) -> str:
    """Go sandboxPackKey: a pack name as written, a path cleaned with a
    trailing pack.yaml dropped."""
    text = str(ref or "").strip()
    if "/" not in text and "\\" not in text:
        return text
    clean = os.path.normpath(text)
    if os.sep == "/" and clean.startswith("//"):
        clean = "/" + clean.lstrip("/")
    if os.path.basename(clean) == "pack.yaml":
        clean = os.path.dirname(clean)
    return clean


def _sandbox_egress_pattern(pattern: str) -> tuple[str, Any] | None:
    """("net", ip_network) or ("wild" | "host", name) for an egress pattern
    (Go ParseOpenShellEgressPattern, for coverage only), or None."""
    import ipaddress

    p = str(pattern).strip().lower()
    if p.startswith("*."):
        return ("wild", p[2:].removesuffix("."))
    candidate = p[1:-1] if p.startswith("[") and p.endswith("]") else p
    try:
        net = ipaddress.ip_network(candidate, strict=False)
    except ValueError:
        return ("host", p.removesuffix(".")) if p and "*" not in p else None
    if isinstance(net, ipaddress.IPv6Network) and net.network_address.ipv4_mapped is not None and net.prefixlen >= 96:
        net = ipaddress.ip_network(f"{net.network_address.ipv4_mapped}/{net.prefixlen - 96}", strict=False)
    return ("net", net)


def _sandbox_egress_covers(outer: tuple[str, Any], inner: tuple[str, Any]) -> bool:
    """Go OpenShellEgressPattern.Covers."""
    if outer[0] == "net" or inner[0] == "net":
        return (
            outer[0] == "net"
            and inner[0] == "net"
            and outer[1].version == inner[1].version
            and outer[1].prefixlen <= inner[1].prefixlen
            and inner[1].network_address in outer[1]
        )
    if outer[0] == "wild":
        return (inner[0] == "wild" and inner[1] == outer[1]) or inner[1].endswith("." + outer[1])
    return inner[0] == "host" and inner[1] == outer[1]


def _sandbox_union(base: list[Any], overlay: list[Any]) -> list[str]:
    """Go unionStrings keyed by the normalized connector name."""
    out = [str(v) for v in base]
    seen = {connector_paths.normalize(v) for v in out}
    for v in overlay:
        key = connector_paths.normalize(str(v))
        if key not in seen:
            seen.add(key)
            out.append(str(v))
    return out


def _sandbox_tighten_error(base: Mapping[str, Any], overlay: Mapping[str, Any]) -> str | None:
    """The contradiction Go TightenSandboxAdmin reports for base tightened
    by overlay, or None."""

    def intersection_error(key: str, noun: str, left: list[Any], right: list[Any]) -> str:
        return (
            f"sandbox: combined with sandbox.admin, {key} [{', '.join(str(v) for v in right)}] leaves no {noun} "
            f"(sandbox.admin allows [{', '.join(str(v) for v in left)}])"
        )

    pack, pin = str(overlay.get("required_pack") or "").strip(), str(overlay.get("required_pack_digest") or "")
    base_pin = str(base.get("required_pack_digest") or "")
    same_pack = _sandbox_pack_key(pack) == _sandbox_pack_key(base.get("required_pack"))
    if pack and pin and base_pin and pin != base_pin and same_pack:
        return (
            f"sandbox: combined with sandbox.admin, required_pack_digest {pin} contradicts {base_pin} "
            f"for the same pack {_go_quote(pack)}: no pack content matches both"
        )
    harnesses_base, harnesses = base.get("allowed_harnesses"), overlay.get("allowed_harnesses")
    if isinstance(harnesses_base, list) and isinstance(harnesses, list):
        allowed = {connector_paths.normalize(str(v)) for v in harnesses}
        if not any(connector_paths.normalize(str(v)) in allowed for v in harnesses_base):
            return intersection_error("allowed_harnesses", "harness", harnesses_base, harnesses)
    creds_base, creds = base.get("allowed_credentials"), overlay.get("allowed_credentials")
    if isinstance(creds_base, list) and isinstance(creds, list) and "none" not in creds_base and "none" not in creds:
        if not any(v in creds for v in creds_base):
            return intersection_error("allowed_credentials", "credential", creds_base, creds)
    egress_base, egress = base.get("egress_allow_only"), overlay.get("egress_allow_only")
    if isinstance(egress_base, list) and isinstance(egress, list):
        left = [p for p in (_sandbox_egress_pattern(v) for v in egress_base) if p]
        right = [p for p in (_sandbox_egress_pattern(v) for v in egress) if p]
        if not any(_sandbox_egress_covers(b, o) or _sandbox_egress_covers(o, b) for b in left for o in right):
            return intersection_error("egress_allow_only", "destination", egress_base, egress)
    runtimes_base, runtimes = base.get("runtimes"), overlay.get("runtimes")
    if isinstance(runtimes_base, list) and isinstance(runtimes, list):
        if not any(str(v).strip().lower() == str(o).strip().lower() for v in runtimes_base for o in runtimes):
            return intersection_error("runtimes", "runtime", runtimes_base, runtimes)
    required = _sandbox_union(base.get("required_for") or [], overlay.get("required_for") or [])
    if (base.get("allowed") is False or overlay.get("allowed") is False) and required:
        return (
            f"sandbox: combined with sandbox.admin, allowed: false contradicts required_for [{', '.join(required)}]: "
            "a required agent could not run anywhere"
        )
    if isinstance(harnesses_base, list) and isinstance(harnesses, list):
        admitted = {connector_paths.normalize(str(v)) for v in harnesses}
        combined: list[Any] | None = [v for v in harnesses_base if connector_paths.normalize(str(v)) in admitted]
    else:
        combined = next((v for v in (harnesses_base, harnesses) if isinstance(v, list)), None)
    if combined is not None:
        allowed = _sandbox_canonical_names(combined)
        outside = _sandbox_connectors_outside(_sandbox_canonical_names(required), allowed)
        if outside:
            return (
                f"sandbox: combined with sandbox.admin, required_for [{', '.join(outside)}] is outside "
                f"allowed_harnesses [{', '.join(allowed)}]: a required agent could not run anywhere"
            )
    return None


def validate_sandbox_floors(raw: Mapping[str, Any] | None) -> None:
    """Refuse what the Go loader refuses in the sandbox floors of a raw
    document: every profile ``sandbox`` section (alone and combined with
    ``sandbox.admin``), then ``sandbox.admin``'s managed keys, and both
    under the Secure Client integration. Raises :class:`ValueError` with the
    Go message after its ``config: `` prefix."""
    from defenseclaw import config_writer

    if not isinstance(raw, Mapping):
        return
    view = sandbox_keys.sandbox_view(raw)
    sandbox = view.get("sandbox") if isinstance(view.get("sandbox"), Mapping) else {}
    admin = sandbox.get("admin") if isinstance(sandbox.get("admin"), Mapping) else {}
    guardrail = raw.get("guardrail") if isinstance(raw.get("guardrail"), Mapping) else {}
    profiles = guardrail.get("profiles") if isinstance(guardrail.get("profiles"), Mapping) else {}
    sections = {
        str(name): entry["sandbox"]
        for name, entry in profiles.items()
        if isinstance(entry, Mapping) and isinstance(entry.get("sandbox"), Mapping)
    }
    floor_keys = [key for key in _OPENSHELL_ADMIN_FLOOR_KEYS if admin.get(key) not in (None, "")]
    if (sections or floor_keys) and config_writer.secure_client_document(dict(raw)):
        if sections:
            raise ValueError(f"guardrail: {_SANDBOX_SECURE_CLIENT_PROFILES}")
        raise ValueError(
            "openshell: admin."
            + ", admin.".join(floor_keys)
            + ": managed sandbox keys are not supported with the Secure Client integration"
        )
    for name in sorted(sections):
        where = f"guardrail: guardrail.profiles[{_go_quote(name)}]: "
        error = _sandbox_section_error(sections[name], "sandbox") or _sandbox_tighten_error(admin, sections[name])
        if error:
            raise ValueError(where + error)
    error = _sandbox_section_error(admin, "admin") or _sandbox_host_scope_error(admin)
    if error:
        raise ValueError("openshell: " + error)


def _validate_guardrail_profile(profile: GuardrailProfile) -> None:
    if profile.enabled is not None:
        raise ValueError("enabled " + _PROFILE_FORBIDDEN_KEY)
    if profile.hook_fail_mode:
        raise ValueError("hook_fail_mode " + _PROFILE_FORBIDDEN_KEY)
    _validate_guardrail_mode(profile.mode)
    _validate_guardrail_level("block_at", profile.block_at)
    _validate_guardrail_level("alert_at", profile.alert_at)
    if profile.hilt is not None:
        _validate_guardrail_min_severity(profile.hilt.min_severity)
    seen: dict[str, str] = {}
    for name in sorted(profile.connectors):
        if not name.strip():
            raise ValueError("connectors: empty connector name is not allowed")
        norm = connector_paths.normalize(name)
        if norm in seen:
            raise ValueError(
                f"connectors: {seen[norm]!r} and {name!r} refer to the same connector {norm!r}; keep only one"
            )
        seen[norm] = name
        pc = profile.connectors[name]
        if pc.enabled is not None:
            raise ValueError(f"connectors[{name!r}]: enabled {_PROFILE_FORBIDDEN_KEY}")
        if pc.hook_fail_mode:
            raise ValueError(f"connectors[{name!r}]: hook_fail_mode {_PROFILE_FORBIDDEN_KEY}")
        try:
            _validate_guardrail_mode(pc.mode)
            _validate_guardrail_level("block_at", pc.block_at)
            _validate_guardrail_level("alert_at", pc.alert_at)
            if pc.hilt is not None:
                _validate_guardrail_min_severity(pc.hilt.min_severity)
        except ValueError as exc:
            raise ValueError(f"connectors[{name!r}]: {exc}") from exc


#: Values of ``guardrail.block_at`` / ``alert_at`` (global or per connector),
#: strongest first. Empty (or absent) inherits.
GUARDRAIL_LEVELS = ("CRITICAL", "HIGH", "MEDIUM", "LOW")


def normalize_guardrail_level(value: Any) -> str:
    """A ``block_at`` / ``alert_at`` value as stored: uppercase, "" = inherit.

    Any case is accepted on read. Unknown text is kept (stripped, as
    written) so :meth:`GuardrailConfig.validate` can name it.
    """
    if value is None:
        return ""
    text = str(value).strip()
    return text.upper() if text.upper() in GUARDRAIL_LEVELS else text


def _validate_guardrail_level(name: str, value: Any) -> None:
    level = normalize_guardrail_level(value)
    if level and level not in GUARDRAIL_LEVELS:
        raise ValueError(f"{name}: must be one of {', '.join(GUARDRAIL_LEVELS)} (got {level!r})")


def _validate_guardrail_mode(mode: str) -> None:
    if (mode or "").strip() not in {"", "observe", "action"}:
        raise ValueError(f'invalid guardrail mode {mode!r} (want "observe" or "action")')


def _validate_guardrail_hook_fail_mode(mode: str) -> None:
    if (mode or "").strip().lower() not in {"", "open", "closed"}:
        raise ValueError(f'invalid hook_fail_mode {mode!r} (want "open" or "closed")')


def _validate_guardrail_min_severity(sev: str) -> None:
    if (sev or "").strip().upper() not in {"", "LOW", "MEDIUM", "HIGH", "CRITICAL"}:
        raise ValueError(f"invalid hilt.min_severity {sev!r} (want LOW, MEDIUM, HIGH, or CRITICAL)")


@dataclass
class NotificationSourceFilter:
    """Per-source toggles for the user-session notifier dispatcher.

    Mirrors :class:`config.NotificationSourceFilter` in
    ``internal/config/notifications.go``. Defaults are all True so a
    fresh ``notifications.enabled: true`` install reports every
    block surface; operators dial down by flipping individual
    sub-fields off.
    """

    hook: bool = True
    guardrail: bool = True
    asset_policy: bool = True


def _default_notifications_enabled() -> bool:
    """Mirror Go's ``config.DefaultNotificationsEnabledFor`` for this host.

    macOS and native Windows both have an attended consumer desktop
    notification surface, so fresh installs opt in by default. Every other OS
    waits for an explicit ``defenseclaw setup notifications on`` opt-in. Implemented as a
    free function (not a literal default) so the platform check is
    evaluated at config-construction time, not module-import time —
    important for unit tests that monkey-patch ``platform.system``.
    """
    return platform.system() in {"Darwin", "Windows"}


@dataclass
class NotificationsSubstrateConfig:
    """``notifications.substrate`` (mirrors Go ``NotificationsSubstrateConfig``)."""

    asks: bool = True
    task_end: bool = True


@dataclass
class NotificationsConfig:
    """User-session OS notifications. Mirrors internal/config.NotificationsConfig.

    Master switch ``enabled`` defaults to ``True`` on macOS and Windows and
    ``False`` elsewhere — same matrix as Go's
    ``DefaultNotificationsEnabledFor``. ``defenseclaw setup
    notifications`` (the single-prompt onboarding wizard) is still
    the canonical opt-in path; operators dialing noise back down can
    flip individual category / source / throttle fields.

    Category defaults favor signal over noise: ``block_enforced``
    and ``hitl_approval`` are on so users see real blocks and real
    chat-side asks, while ``block_would_block`` is OFF so the
    observe-mode "would have blocked / would have asked" toasts
    stay quiet by default. Keep these defaults in lockstep with the
    viper SetDefault calls in ``internal/config/config.go``.

    Throttle defaults match the Go side
    (``dedup_window=30s``, ``max_per_minute=12``); zero values are
    interpreted as "use the default" rather than "no throttle".
    """

    enabled: bool = field(default_factory=_default_notifications_enabled)
    block_enforced: bool = True
    block_would_block: bool = False
    hitl_approval: bool = True
    sources: NotificationSourceFilter = field(default_factory=NotificationSourceFilter)
    # Stored as the same string viper accepts on the Go side so the
    # YAML round-trips through both ends without translation.
    dedup_window: str = "30s"
    max_per_minute: int = 12
    # ``notifications.substrate``: ``substrate watch`` and the attached
    # launcher (B3.6). Both on by default; still need ``enabled``.
    substrate: NotificationsSubstrateConfig = field(default_factory=lambda: NotificationsSubstrateConfig())


@dataclass
class RoutingConfig:
    """Semantic model routing configuration."""

    enabled: bool = False
    version: str = ""
    port: int = 0
    algorithm: str = ""
    # Keep the nested routing graph as mappings/lists rather than duplicating
    # the rapidly evolving Go DTO hierarchy here.  Python setup commands only
    # toggle the lifecycle fields above, but these values must still be part of
    # the modeled v8 snapshot: otherwise changing ``enabled`` on a disabled
    # config replaces the entire routing block and silently drops the model
    # catalog, signals, and decisions.
    remote: dict[str, Any] = field(default_factory=dict)
    models: list[dict[str, Any]] = field(default_factory=list)
    signals: dict[str, Any] = field(default_factory=dict)
    decisions: list[dict[str, Any]] = field(default_factory=list)
    # 1.0.10 keys (Go internal/config/routing_policy.go). Absent keeps the
    # 1.0.9 meaning; validation is the v8 schema plus the Go gateway.
    classifier: str = ""
    min_confidence: float = 0.0
    on_classifier_error: str = ""
    default_alias: str = ""
    categories: dict[str, Any] = field(default_factory=dict)
    allow_user_override: bool = False
    sensitive: dict[str, Any] = field(default_factory=dict)
    systemone: dict[str, Any] = field(default_factory=dict)
    route_only: dict[str, Any] = field(default_factory=dict)
    # routing.context: bounded recent context for the router (recent_user_turns,
    # include_first_user_turn, max_bytes, per_turn_bytes, include_tool_names).
    context: dict[str, Any] = field(default_factory=dict)
    # routing.admin: the floor keys (S1) plus rules / budgets / visibility
    # (S11), kept as a mapping so every key round-trips.
    admin: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {"enabled": self.enabled}
        if self.version:
            d["version"] = self.version
        if self.port:
            d["port"] = self.port
        if self.algorithm:
            d["algorithm"] = self.algorithm
        if self.remote:
            d["remote"] = copy.deepcopy(self.remote)
        if self.models:
            d["models"] = copy.deepcopy(self.models)
        if self.signals:
            d["signals"] = copy.deepcopy(self.signals)
        if self.decisions:
            d["decisions"] = copy.deepcopy(self.decisions)
        for name in ("classifier", "on_classifier_error", "default_alias"):
            if getattr(self, name):
                d[name] = getattr(self, name)
        if self.min_confidence:
            d["min_confidence"] = self.min_confidence
        if self.allow_user_override:
            d["allow_user_override"] = True
        for name in ROUTING_NESTED_1010_KEYS:
            if getattr(self, name):
                d[name] = copy.deepcopy(getattr(self, name))
        return d


# Nested routing keys added in 1.0.10, kept as raw mappings.
ROUTING_NESTED_1010_KEYS = ("categories", "sensitive", "systemone", "route_only", "admin", "context")


@dataclass
class SubstrateAPIConfig:
    """``substrate.api``: how the cluster components reach ate-api-server."""

    address: str = ""
    server_name: str = ""
    ca_file: str = ""
    auth: str = ""
    token_file: str = ""
    credential_bundle: str = ""


@dataclass
class SubstrateOIDCConfig:
    issuer: str = ""
    client_id: str = ""
    groups_claim: str = ""


@dataclass
class SubstrateWorkloadOIDCConfig:
    issuer: str = ""
    audience: str = ""
    # Bind the entry to the workloads it trusts (GAP-0043): subject exact or
    # a prefix ending in ":*" or "/*" (whole segments only; a raw prefix or a
    # bare "*" is refused), claims compared exactly.
    subject: str = ""
    claims: dict[str, str] = field(default_factory=dict)


@dataclass
class SubstrateRevocationConfig:
    """substrate.identity.revocation (mirror of Go SubstrateRevocationConfig).

    enabled None is the default (on); managed_enterprise may not turn it
    off. Durations are Go duration strings; "" is the default (5s, and for
    max_stale 60s or 2 x sync_interval, whichever is longer). max_stale is
    at least 2 x sync_interval; the Go config validation refuses it
    otherwise. max_tokens_per_person None is the default (64)."""

    enabled: bool | None = None
    sync_interval: str = ""
    max_stale: str = ""
    max_tokens_per_person: int | None = None


@dataclass
class SubstrateIdentityConfig:
    issuer: str = ""
    audience: str = ""
    token_lifetime_seconds: int | None = None
    actor_cert_oid: str = ""
    # The actor token key set (GAP-0194): empty is the idp Service,
    # https://idp.<substrate namespace>.svc/openid/v1/jwks, whatever the
    # issuer is; keys_ca_file empty is the servicedns trust bundle.
    keys_url: str = ""
    keys_ca_file: str = ""
    oidc: SubstrateOIDCConfig = field(default_factory=SubstrateOIDCConfig)
    workload_oidc: list[SubstrateWorkloadOIDCConfig] = field(default_factory=list)
    # Groups whose members are Substrate administrators (GAP-0191).
    admin_groups: list[str] = field(default_factory=list)
    # Ended sign-ins (B5.1): logout, logout --all, admin revoke.
    revocation: SubstrateRevocationConfig = field(default_factory=SubstrateRevocationConfig)
    # False turns the Kubernetes sign-in off (None = on, GAP-0939).
    kube_sign_in: bool | None = None


@dataclass
class SubstrateServicesConfig:
    actor: str = ""
    admin: str = ""


@dataclass
class SubstrateUploadScanConfig:
    # Secret scan of a project copy before upload (B1): max_file_bytes
    # (8 MiB), time_budget (120s), secret_action replace or hold_back (the
    # admin-off switch), placeholder_form token or env.
    max_file_bytes: int | None = None
    time_budget: str = ""
    secret_action: str = ""
    placeholder_form: str = ""


@dataclass
class SubstrateLauncherConfig:
    # ask (default), on or off: keys typed while a launcher's terminal link
    # is down (B3.1); a launcher flag only tightens it.
    key_replay: str = ""
    upload_scan: SubstrateUploadScanConfig = field(default_factory=lambda: SubstrateUploadScanConfig())


@dataclass
class SubstrateFilesConfig:
    # Admin switches of substrate push and sync --watch; None means on.
    push: bool | None = None
    sync: bool | None = None


@dataclass
class SubstrateGitConfig:
    # How agents reach private repositories (B2 2.5). https_rewrite is a
    # list of {"from": ..., "to": ...} pairs added to the rules every actor
    # image bakes in (None means the built-in default of the three SaaS
    # hosts); a "to" must end in "/". submodules and lfs: None means on.
    https_rewrite: list[dict[str, str]] | None = None
    submodules: bool | None = None
    lfs: bool | None = None
    # allow | ask | deny ("" means ask): pull --push-branch (B2 2.4).
    push_branch: str = ""


@dataclass
class SubstrateUnattendedConfig:
    asks: str = ""
    ask_timeout: str = ""
    telemetry_sampling: float | None = None


@dataclass
class SubstratePortForwardConfig:
    # auto (default: on), on or off (the admin switch).
    enabled: str = ""
    ports: str = ""  # "1024-65535" (default) or "3000,8000-8999"; never below 1024 or the relay port 8080
    max_streams: int | None = None  # open forwarded connections per actor on each gateway replica; None = 32


@dataclass
class SubstrateMCPBridgeConfig:
    # auto (default: on in open source, off in managed), on or off.
    enabled: str = ""
    max_servers: int | None = None  # bridged servers per actor on each gateway replica; None = 4
    message_max_bytes: int | None = None  # a bigger JSON-RPC message is refused; None = 1 MiB


@dataclass
class SubstrateInteractiveConfig:
    port_forward: SubstratePortForwardConfig = field(default_factory=SubstratePortForwardConfig)
    mcp_bridge: SubstrateMCPBridgeConfig = field(default_factory=SubstrateMCPBridgeConfig)
    idle_close: str = ""  # Go duration, 1m to 24h; "" = 30m


@dataclass
class SubstrateRateLimitsConfig:
    per_actor_rps: float | None = None
    per_atespace_rps: float | None = None


@dataclass
class SubstrateUsageConfig:
    # Go internal/config/substrate_usage.go: None = on; 1s-30s, None = 5s.
    enabled: bool | None = None
    sync_interval: str = ""


@dataclass
class SubstrateExtprocUIDConfig:
    cache_ttl: str = ""
    stale_max: str = ""


@dataclass
class SubstrateExtprocChainConfig:
    check_budget: str = ""
    send_budget: str = ""
    queue_size: int | None = None
    failure_mode: str = ""


@dataclass
class SubstrateExtprocAskConfig:
    hold: str = ""


@dataclass
class SubstrateExtprocJudgeConfig:
    url: str = ""
    token_file: str = ""
    ca_file: str = ""
    timeout: str = ""


@dataclass
class SubstrateExtprocDLPConfig:
    credential_headers: str = ""


@dataclass
class SubstrateExtprocRateLimitsConfig:
    per_actor_rps: float | None = None


@dataclass
class SubstrateExtprocConfig:
    """``substrate.extproc``: the egress callout (mirrors Go
    ``SubstrateExtprocConfig``; the callout validates the same bounds)."""

    enabled: bool | None = None
    failure_mode: str = ""
    body_inspection: str = ""
    body_max_bytes: int | None = None
    mcp_hosts: list[str] = field(default_factory=list)
    body_hosts: list[str] = field(default_factory=list)
    cluster_domains: list[str] = field(default_factory=list)
    actor_trust_domain: str = ""
    egress_peers: list[str] = field(default_factory=list)
    request_access: str = ""
    log_headers: bool = False
    redact_headers: list[str] = field(default_factory=list)
    blocklist_files: list[str] = field(default_factory=list)
    actor_secrets_dir: str = ""
    uid: SubstrateExtprocUIDConfig = field(default_factory=SubstrateExtprocUIDConfig)
    chain: SubstrateExtprocChainConfig = field(default_factory=SubstrateExtprocChainConfig)
    ask: SubstrateExtprocAskConfig = field(default_factory=SubstrateExtprocAskConfig)
    judge: SubstrateExtprocJudgeConfig = field(default_factory=SubstrateExtprocJudgeConfig)
    dlp: SubstrateExtprocDLPConfig = field(default_factory=SubstrateExtprocDLPConfig)
    rate_limits: SubstrateExtprocRateLimitsConfig = field(default_factory=SubstrateExtprocRateLimitsConfig)


@dataclass
class SubstrateLLMCredentialConfig:
    provider_uri: str = ""


@dataclass
class SubstrateLLMConfig:
    providers: list[str] = field(default_factory=list)
    credential: SubstrateLLMCredentialConfig = field(default_factory=SubstrateLLMCredentialConfig)
    # Bedrock model IDs actors may call; another model goes to the first (GAP-0008).
    bedrock_models: list[str] = field(default_factory=list)


@dataclass
class SubstrateEgressConfig:
    allow: list[str] = field(default_factory=list)
    # None = every ecosystem pack (Go nil); [] = none.
    ecosystem_packs: list[str] | None = None
    registries: list[str] = field(default_factory=list)
    # Hosts added to the built-in echo hosts: no secret is added there
    # unless the entry sets inject.allow_echo (Go NoSwapHosts).
    no_swap_hosts: list[str] = field(default_factory=list)


@dataclass
class SubstrateRegistryAuthConfig:
    """``substrate.templates.registry_auth`` (mirrors Go
    ``SubstrateRegistryAuthConfig``, GAP-0190): template registry logins,
    each for exactly one host; unset is anonymous."""

    docker_config: str = ""
    ecr_hosts: list[str] = field(default_factory=list)


@dataclass
class SubstrateTemplatesConfig:
    """``substrate.templates`` (mirrors Go ``SubstrateTemplatesConfig``):
    how the controller admits template images (trust anchors from an
    admin-only Secret, image allow lists, revoked digests)."""

    trust_anchors: str = ""
    min_policy_generation: int = 0
    max_age: str = ""
    allow_unverified_base: bool = False
    allowed_images: list[str] = field(default_factory=list)
    profile_images: dict[str, list[str]] = field(default_factory=dict)
    volume_images: list[str] = field(default_factory=list)
    plain_http_registries: list[str] = field(default_factory=list)
    revoked_digests: list[str] = field(default_factory=list)
    registry_auth: SubstrateRegistryAuthConfig = field(default_factory=SubstrateRegistryAuthConfig)


@dataclass
class SubstrateSecretInject:
    hosts: list[str] = field(default_factory=list)
    header: str = ""
    prefix: str = ""
    placeholder: str = ""
    # Lets the secret be added on a host that returns requests (Go AllowEcho).
    allow_echo: bool = False


@dataclass
class SubstrateSecret:
    """One ``substrate.secrets`` entry: a reference, never a value."""

    name: str = ""
    source: str = ""
    inject: SubstrateSecretInject = field(default_factory=SubstrateSecretInject)
    scope: str = ""
    profiles: list[str] = field(default_factory=list)


@dataclass
class SubstrateBundleOCIStage:
    """One ``substrate.bundles.oci.stages`` entry (mirrors Go
    ``SubstrateBundleOCIStage``): ``ref`` is ``host/repo@sha256:<hex>``."""

    stage: str = ""
    ref: str = ""
    atespaces: list[str] = field(default_factory=list)


@dataclass
class SubstrateBundleOCIConfig:
    """``substrate.bundles.oci`` (Preview, GAP-0437; mirrors Go
    ``SubstrateBundleOCIConfig``): stage bundles pulled from an OCI registry
    by digest. Off by default."""

    enabled: bool = False
    credentials_file: str = ""
    ca_file: str = ""
    auth_hosts: list[str] = field(default_factory=list)
    timeout: str = ""
    stages: list[SubstrateBundleOCIStage] = field(default_factory=list)


@dataclass
class SubstrateBundlesConfig:
    """``substrate.bundles``: signed policy bundles for the cluster (mirrors
    Go ``SubstrateBundlesConfig``). Empty strings take the defaults: the
    chart's anchors mount, the ``defenseclaw-bundle-inbox`` ConfigMap and a
    10 s refresh."""

    enabled: bool = False
    anchors_file: str = ""
    inbox: str = ""
    refresh_interval: str = ""
    oci: SubstrateBundleOCIConfig = field(default_factory=SubstrateBundleOCIConfig)


@dataclass
class SubstrateSelfServiceSecretsConfig:
    """substrate.self_service_secrets (Go SubstrateSelfServiceSecretsConfig)."""

    # bindings (default), values_only or off.
    mode: str = ""
    namespace: str = ""
    provider: str = ""
    max_per_person: int = 0
    # ask (default) or refuse, for a host no template covers.
    outside_templates: str = ""
    ask_timeout: str = ""
    allow_echo_bindings: bool = False


@dataclass
class SubstrateSecretTemplate:
    """One substrate.secret_templates entry (Go SubstrateSecretTemplate)."""

    name: str = ""
    # None = unset (a built-in template keeps its hosts); [] = no host
    # without an administrator. A save keeps the difference (Go MarshalYAML).
    hosts: list[str] | None = None
    header: str = ""
    form: str = ""
    basic_user: str = ""
    profiles: list[str] = field(default_factory=list)
    registry: str = ""


@dataclass
class SubstrateActivityConfig:
    """``substrate.activity``: the agent state in ``substrate list`` and
    ``status`` and the administrator's notification switch (mirrors Go
    ``SubstrateActivityConfig``). ``status_window`` is how recent a model or
    hook call must be to show "thinking" ("" = 20s, "0s" = off).
    ``notifications`` is ``auto`` (the person's own ``notifications.substrate``
    keys decide) or ``off`` (the administrator's switch)."""

    status_window: str = ""
    notifications: str = ""


@dataclass
class SubstrateSkillsScanConfig:
    # None = on (Go *bool); False is the admin-off switch.
    enabled: bool | None = None
    timeout: str = ""  # Go duration, default 20s, at most 10m


@dataclass
class SubstrateSkillsConfig:
    """``substrate.skills``: the gateway's scan of skill folders an agent adds
    while it runs (mirrors Go ``SubstrateSkillsConfig``)."""

    scan: SubstrateSkillsScanConfig = field(default_factory=SubstrateSkillsScanConfig)
    pending_wait: str = ""  # Go duration, default 8s, at most 8s (kit's 9 s first attempt); one deadline per hook post


@dataclass
class SubstrateConfig:
    """``substrate:``, DefenseClaw on Agent Substrate (mirrors Go
    ``SubstrateConfig``). Off by default and read only in the cluster; the
    gateway validates it (``config.SubstrateConfig.Validate``). An untouched
    block is not written, as Go's ``omitempty``."""

    enabled: bool = False
    api: SubstrateAPIConfig = field(default_factory=SubstrateAPIConfig)
    supported_versions: str = ""
    identity: SubstrateIdentityConfig = field(default_factory=SubstrateIdentityConfig)
    services: SubstrateServicesConfig = field(default_factory=SubstrateServicesConfig)
    launcher_atespaces: dict[str, list[str]] = field(default_factory=dict)
    require_attested_templates: bool | None = None
    templates: SubstrateTemplatesConfig = field(default_factory=SubstrateTemplatesConfig)
    default_sandbox_class: str = ""
    idle_suspend_after: str = ""
    # Opt-in: without a CPU feed, silence alone is idle, an attached
    # actor's too (GAP-0534).
    idle_suspend_without_cpu: bool | None = None
    # block (default) or alert: a request after a secret read at the egress
    # callout; the leader reads it (GAP-0250).
    chain_egress_action: str = ""
    # auto (default), required or off: how the gateway reaches an actor's
    # relay (TLS when the template's kit serves it).
    relay_tls: str = ""
    # auto (default), flag or refuse: a second relay certificate for an actor
    # without proof of the live key (auto: refuse in managed, flag in OSS).
    relay_cert_reissue: str = ""
    # Workspace upload cap through the admin attach route (E23); None = 1 GiB.
    workspace_max_bytes: int | None = None
    launcher: SubstrateLauncherConfig = field(default_factory=SubstrateLauncherConfig)
    files: SubstrateFilesConfig = field(default_factory=SubstrateFilesConfig)
    git: SubstrateGitConfig = field(default_factory=SubstrateGitConfig)
    unattended: SubstrateUnattendedConfig = field(default_factory=SubstrateUnattendedConfig)
    interactive: SubstrateInteractiveConfig = field(default_factory=SubstrateInteractiveConfig)
    rate_limits: SubstrateRateLimitsConfig = field(default_factory=SubstrateRateLimitsConfig)
    usage: SubstrateUsageConfig = field(default_factory=SubstrateUsageConfig)
    extproc: SubstrateExtprocConfig = field(default_factory=SubstrateExtprocConfig)
    llm: SubstrateLLMConfig = field(default_factory=SubstrateLLMConfig)
    egress: SubstrateEgressConfig = field(default_factory=SubstrateEgressConfig)
    secrets: list[SubstrateSecret] = field(default_factory=list)
    self_service_secrets: SubstrateSelfServiceSecretsConfig = field(default_factory=SubstrateSelfServiceSecretsConfig)
    secret_templates: list[SubstrateSecretTemplate] = field(default_factory=list)
    allow_passthrough_for: list[str] = field(default_factory=list)
    admin: SandboxAdminConfig = field(default_factory=SandboxAdminConfig)
    bundles: SubstrateBundlesConfig = field(default_factory=SubstrateBundlesConfig)
    activity: SubstrateActivityConfig = field(default_factory=SubstrateActivityConfig)
    skills: SubstrateSkillsConfig = field(default_factory=SubstrateSkillsConfig)


@dataclass
class FleetConfig:
    """Edge Connector fleet management configuration.

    Mirrors internal/config.FleetConfig. Secret fields hold the NAME of the
    environment variable (the _env pattern), not the secret itself.
    """

    enabled: bool = False
    api_token_env: str = "DCLAW_FLEET_API_TOKEN"
    tenant_tokens_env: str = ""
    mqtt_broker_url: str = ""
    mqtt_user_env: str = "DCLAW_MQTT_USER"
    mqtt_pass_env: str = "DCLAW_MQTT_PASS"
    mqtt_require_tls: bool = False
    ota_key_env: str = "DCLAW_OTA_HMAC_KEY"
    emergency_key_env: str = "DCLAW_EMERGENCY_KEY"
    device_key_env: str = "DCLAW_DEVICE_KEY"
    auto_register: bool = False
    allow_key_over_http: bool = False
    trust_proxy_headers: bool = False
    verdict_cache_size: int = 4096
    policy_compiler_path: str = ""

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {}
        if self.enabled:
            d["enabled"] = True
        for fld in (
            "api_token_env", "tenant_tokens_env", "mqtt_broker_url",
            "mqtt_user_env", "mqtt_pass_env", "ota_key_env",
            "emergency_key_env", "device_key_env", "policy_compiler_path",
        ):
            v = getattr(self, fld)
            if v:
                d[fld] = v
        for fld in ("mqtt_require_tls", "auto_register", "allow_key_over_http",
                     "trust_proxy_headers"):
            v = getattr(self, fld)
            if v:
                d[fld] = v
        if self.verdict_cache_size and self.verdict_cache_size != 4096:
            d["verdict_cache_size"] = self.verdict_cache_size
        return d


@dataclass
class AIRuntimeConfig:
    """AI Discovery runtime planes -- what actually ran.

    Mirrors internal/config.AIRuntimeConfig. Disabled by default. The planes
    read process argv, which the inventory scanner deliberately does not
    collect; argv is classified as content on the wire and governed by each
    destination's redaction profile. Environment variable values are never
    read on any of these paths.
    """

    enabled: bool = False
    poll_interval_s: int = 0
    min_risk_to_report: int = 0
    planes: list[str] = field(default_factory=list)
    enable_host_plane: bool = False
    enable_file_drop_detection: bool = False
    file_drop_roots: list[str] = field(default_factory=list)
    dns_capture: bool = False
    chain_window_min: int = 0
    sanctioned_endpoints: list[str] = field(default_factory=list)
    # None means "not stated", which resolves to enabled. Distinguishing that
    # from an explicit false matters: disabling correlation removes the
    # inventory read, it does not make findings score as though the inventory
    # disagreed.
    correlate: bool | None = None


FULL_RUNTIME_PLANES: tuple[str, ...] = ("a", "b", "c")
USER_RUNTIME_PLANES: tuple[str, ...] = ("a", "b")


def runtime_planes_for_enable(
    runtime: AIRuntimeConfig, *, host_plane: bool, runtime_visibility: bool | None = None
) -> list[str]:
    planes = list(FULL_RUNTIME_PLANES if host_plane else USER_RUNTIME_PLANES)
    if runtime_visibility is None:
        runtime_visibility = any(
            str(plane).strip().lower() == "d" for plane in (runtime.planes or [])
        )
    if runtime_visibility:
        planes.append("d")
    return planes


def enable_user_runtime_planes(runtime: AIRuntimeConfig) -> list[tuple[str, object, object]]:
    """Turn on the unprivileged runtime planes without opting into Plane C."""

    desired: tuple[tuple[str, object], ...] = (
        ("enabled", True),
        ("planes", runtime_planes_for_enable(runtime, host_plane=False)),
        ("enable_host_plane", False),
    )
    changes: list[tuple[str, object, object]] = []
    for field_name, value in desired:
        current = getattr(runtime, field_name)
        if field_name == "planes":
            current_planes = [str(item).strip().lower() for item in (current or [])]
            if current_planes == value:
                continue
        elif current == value:
            continue
        changes.append((field_name, current, value))
        setattr(runtime, field_name, value)
    return changes


def enable_all_runtime_planes(runtime: AIRuntimeConfig) -> list[tuple[str, object, object]]:
    """Turn on the standard runtime planes, including the host plane.

    Plane C only runs when both ``planes`` lists ``c`` and
    ``enable_host_plane`` is true. Returns the fields that actually
    changed so callers can preview the same diff they persist.
    """

    desired: tuple[tuple[str, object], ...] = (
        ("enabled", True),
        ("planes", runtime_planes_for_enable(runtime, host_plane=True)),
        ("enable_host_plane", True),
    )
    changes: list[tuple[str, object, object]] = []
    for field_name, value in desired:
        current = getattr(runtime, field_name)
        if field_name == "planes":
            current_planes = [str(item).strip().lower() for item in (current or [])]
            if current_planes == value:
                continue
        elif current == value:
            continue
        changes.append((field_name, current, value))
        setattr(runtime, field_name, value)
    return changes


def runtime_plane_c_selected(runtime: Any) -> bool:
    """Whether Plane C runs: the runtime planes are enabled and Go's
    ``AIRuntimeConfig.EffectivePlanes`` contains ``c`` (an empty ``planes``
    list plus ``enable_host_plane``, or ``c`` listed with it)."""
    if runtime is None or not bool(getattr(runtime, "enabled", False)):
        return False
    if not bool(getattr(runtime, "enable_host_plane", False)):
        return False
    planes = [str(plane).strip().lower() for plane in (getattr(runtime, "planes", None) or [])]
    return not planes or "c" in planes


# enterprise.tetragon (the old name of enterprise.kernel, below): how the
# managed Linux sensor helper uses the Tetragon the host already runs. Python
# has no enterprise mirror (only the lifecycle acts on the block), so these
# read it as config.yaml writes it, for
# `config get --effective`. They mirror Go's
# EnterpriseTetragonConfig.Effective and Config.TetragonMode.
TETRAGON_DEFAULTS: dict[str, str] = {
    "mode": "consume",
    "burn_in": "168h",
    "enforce_ack": "",
    "customer_events": "agent",
}


def tetragon_block(document: Any) -> dict[str, Any]:
    """``enterprise.tetragon`` exactly as a config document writes it ({} when absent)."""
    enterprise = document.get("enterprise") if isinstance(document, dict) else None
    block = enterprise.get("tetragon") if isinstance(enterprise, dict) else None
    return dict(block) if isinstance(block, dict) else {}


def _tetragon_text(value: Any) -> str:
    # A YAML 1.1 loader (PyYAML's safe_load) reads an unquoted ``off`` as
    # False; the Go loader and the v8 schema read the string "off".
    if isinstance(value, bool):
        return "on" if value else "off"
    return str(value).strip()


def _tetragon_acks(value: Any) -> str | list[str]:
    """``enforce_ack`` as Go's TetragonEnforceAcks marshals it: trimmed, without
    empty items or repeats, in the order written; one digest is the string
    (``""`` for none) and several are a list (a ring upgrade approves two
    builds at once)."""
    items = value if isinstance(value, list) else [value]
    out: list[str] = []
    for item in items:
        text = _tetragon_text(item) if item is not None else ""
        if text and text not in out:
            out.append(text)
    if not out:
        return ""
    return out[0] if len(out) == 1 else out


def effective_tetragon(
    document: Any,
    *,
    deployment_mode: str,
    runtime: Any,
    os_name: str,
) -> dict[str, tuple[str, str]]:
    """Each ``enterprise.tetragon`` key as the managed sensor helper runs it,
    with its source: ``config:enterprise.tetragon.<key>`` or ``builtin``.

    The mode is capped at ``off`` where the helper does not use Tetragon:
    macOS and Windows ignore the block, only a managed Linux deployment has
    the helper, and Plane C must be selected. ``enforce_ack`` (one digest, or a
    list during a ring upgrade) is marked inert unless the mode is
    ``enforce``, and ``customer_events`` when the mode is ``off`` (no event
    stream). The caps that need the helper's own state (a stale ack, the
    Tetragon version) are reported by
    ``sudo /opt/defenseclaw/bin/defenseclaw-gateway enterprise linux kernel verify``.
    """
    # The old name and enterprise.kernel are one block: a config that writes
    # only enterprise.kernel runs those values, so this view shows them too.
    block, key = kernel_block(document)
    return _effective_kernel_block(block, key, deployment_mode=deployment_mode, runtime=runtime, os_name=os_name)


# enterprise.kernel: the new name of enterprise.tetragon (accepted until
# 1.2.0), plus backend. They mirror Go's EnterpriseConfig.KernelBlock and
# EnterpriseKernelConfig.Effective.
KERNEL_BACKENDS = ("auto", "tetragon", "shirudo", "native")

# The opt-in kernel controls (Preview), by family, as Go's kernel.Expand reads
# enterprise.kernel.controls. policies/kernel/optin/linux/controls.yaml is the
# source; a CLI test keeps this table equal to it.
KERNEL_OPTIN_FAMILIES: dict[str, tuple[str, ...]] = {
    "kernel.agent_hook_config_write": ("kernel.agent_hook_config_write",),
    "kernel.credential_file_read": (
        "kernel.credential_file_read.aws_config",
        "kernel.credential_file_read.aws_credentials",
        "kernel.credential_file_read.azure",
        "kernel.credential_file_read.docker",
        "kernel.credential_file_read.gcloud",
        "kernel.credential_file_read.kube",
    ),
}


def expand_kernel_controls(names: list[Any]) -> list[str]:
    """The sorted opt-in control ids ``names`` turn on: a family name or an id,
    any case, repeats folded. Raises ValueError naming an unknown entry, as Go's
    loader refuses it."""
    ids = {control for family in KERNEL_OPTIN_FAMILIES.values() for control in family}
    out: set[str] = set()
    for item in names:
        name = _tetragon_text(item).lower() if item is not None else ""
        if not name:
            continue
        if name in KERNEL_OPTIN_FAMILIES:
            out.update(KERNEL_OPTIN_FAMILIES[name])
        elif name in ids:
            out.add(name)
        else:
            raise ValueError(f"enterprise.kernel.controls: {name!r} is not an opt-in kernel control or family")
    return sorted(out)


_TETRAGON_KEYS = ("mode", "burn_in", "enforce_ack", "customer_events")
_KERNEL_KEYS = (*_TETRAGON_KEYS, "backend", "controls")


def _kernel_block_written(block: dict[str, Any], keys: tuple[str, ...]) -> bool:
    """Whether a block sets any of ``keys``, as Go's tetragonEmpty and
    kernelEmpty read it: a key written as an empty string (or an empty ack or
    controls list) is not, and neither is a key the block does not have."""
    for key, value in block.items():
        if key not in keys or value is None:
            continue
        if key == "enforce_ack":
            if _tetragon_acks(value):
                return True
        elif key == "controls":
            if (value if isinstance(value, list) else [value]):
                return True
        elif _tetragon_text(value):
            return True
    return False


def kernel_block(document: Any) -> tuple[dict[str, Any], str]:
    """The kernel block the managed sensor helper runs, and the key it is read
    from: ``enterprise.kernel``, or ``enterprise.tetragon`` (its old name)
    when only that one is written. A document that writes both is refused,
    as the Go loader refuses it."""
    enterprise = document.get("enterprise") if isinstance(document, dict) else None
    kernel = enterprise.get("kernel") if isinstance(enterprise, dict) else None
    kernel = dict(kernel) if isinstance(kernel, dict) else {}
    old = tetragon_block(document)
    kernel_written = _kernel_block_written(kernel, _KERNEL_KEYS)
    old_written = _kernel_block_written(old, _TETRAGON_KEYS)
    if old_written and not kernel_written:
        return old, "tetragon"
    if kernel_written and old_written:
        raise ValueError(
            "enterprise.kernel and enterprise.tetragon are both set; enterprise.tetragon is the old name of "
            "enterprise.kernel (accepted until 1.2.0): move its keys into enterprise.kernel and remove it"
        )
    return kernel, "kernel"


def effective_kernel(
    document: Any,
    *,
    deployment_mode: str,
    runtime: Any,
    os_name: str,
) -> dict[str, tuple[str, str]]:
    """Each ``enterprise.kernel`` key as the managed sensor helper runs it,
    with its source, read from ``enterprise.kernel`` or its old name
    ``enterprise.tetragon`` (which has no backend: auto). Caps as
    :func:`effective_tetragon`. Raises ValueError when both blocks are set."""
    block, key = kernel_block(document)
    view = _effective_kernel_block(block, key, deployment_mode=deployment_mode, runtime=runtime, os_name=os_name)
    backend = block.get("backend") if key == "kernel" else None
    if backend is None:
        view["backend"] = ("auto", "builtin")
    else:
        text = _tetragon_text(backend).lower()
        view["backend"] = (text if text in KERNEL_BACKENDS else "auto", f"config:enterprise.{key}.backend")
    controls = block.get("controls") if key == "kernel" else None
    if not controls:
        view["controls"] = ([], "builtin (no opt-in control)")
    else:
        names = expand_kernel_controls(controls if isinstance(controls, list) else [controls])
        view["controls"] = (names, "config:enterprise.kernel.controls (Preview; changes the kernel_policy digest)")
    return view


def _effective_kernel_block(
    written: dict[str, Any],
    key_name: str,
    *,
    deployment_mode: str,
    runtime: Any,
    os_name: str,
) -> dict[str, tuple[str, str]]:
    view: dict[str, tuple[Any, str]] = {}
    for key, default in TETRAGON_DEFAULTS.items():
        value = written.get(key)
        if value is None:
            view[key] = (default, "builtin")
        elif key == "enforce_ack":
            view[key] = (_tetragon_acks(value), f"config:enterprise.{key_name}.{key}")
        elif key == "customer_events":
            view[key] = (_tetragon_text(value).lower(), f"config:enterprise.{key_name}.{key}")
        else:
            view[key] = (_tetragon_text(value), f"config:enterprise.{key_name}.{key}")
    mode, source = view["mode"]
    mode = mode.lower()
    managed = _is_managed_enterprise_mode(os.environ.get(DEPLOYMENT_MODE_ENV)) or _is_managed_enterprise_mode(
        deployment_mode
    )
    cap = ""
    if os_name != "linux":
        cap = f"macOS and Windows ignore enterprise.{key_name}"
    elif not managed:
        cap = "only the managed Linux sensor helper uses Tetragon"
    elif not runtime_plane_c_selected(runtime):
        cap = "Plane C is off (ai_discovery.runtime.enable_host_plane)"
    view["mode"] = ("off", f"{source}, capped: {cap}") if cap and mode != "off" else (mode, source)
    ack, ack_source = view["enforce_ack"]
    if ack and view["mode"][0] != "enforce":
        view["enforce_ack"] = (ack, f"{ack_source} (inert: the mode is not enforce)")
    events, events_source = view["customer_events"]
    if view["mode"][0] == "off":
        view["customer_events"] = (events, f"{events_source} (inert: the mode is off)")
    return view


@dataclass
class AIDiscoveryConfig:
    enabled: bool = False
    mode: str = "enhanced"
    scan_interval_min: int = 5
    process_interval_s: int = 60
    scan_roots: list[str] = field(default_factory=lambda: ["~"])
    signature_packs: list[str] = field(default_factory=list)
    # sha256 pin of each signature pack by path; a pack that does not match is not loaded.
    signature_pack_digests: dict[str, str] = field(default_factory=dict)
    allow_workspace_signatures: bool = False
    disabled_signature_ids: list[str] = field(default_factory=list)
    include_shell_history: bool = True
    include_package_manifests: bool = True
    include_env_var_names: bool = True
    include_network_domains: bool = True
    # False keeps skill discovery without reading skill-folder contents for facts.
    # Mirrors internal/config.AIDiscoveryConfig.IncludeSkillContentHashes.
    include_skill_content_hashes: bool = True
    # Off by default, like the other opt-ins below it: the address identifies a
    # person rather than an account on one endpoint, and it leaves the endpoint
    # as plaintext. Mirrors internal/config.AIDiscoveryConfig.IncludeUserEmail.
    include_user_email: bool = False
    # Opt-in like include_user_email: the directory principal (UPN) and the
    # session's Kerberos principal identify a person. When on they ride every
    # identity-carrying record, not only inventory. Mirrors IncludeUserPrincipal.
    include_user_principal: bool = False
    # Opt-in: sends each skill's SKILL.md text with the managed skill
    # inventory. Mirrors internal/config.AIDiscoveryConfig.IncludeSkillManifests.
    include_skill_manifests: bool = False
    # Managed Secure Client policy for newly discovered or changed skills.
    skill_scan: dict[str, str | bool] | None = None
    # Child domains of the joined AD realm whose SSSD accounts are verified;
    # empty trusts the joined domain only. Mirrors TrustedADChildDomains.
    trusted_ad_child_domains: list[str] = field(default_factory=list)
    # IDE plugin inventory scope: all | ai_only | off. Mirrors IDEInventory.
    ide_inventory: str = "all"
    lookup_model_provenance_online: bool = False
    max_files_per_scan: int = 1000
    max_file_bytes: int = 512 * 1024
    store_raw_local_paths: bool = False
    confidence_policy_path: str = ""
    require_trusted_binary_paths: bool = False
    trusted_binary_prefixes: list[str] = field(default_factory=list)
    runtime: AIRuntimeConfig = field(default_factory=lambda: AIRuntimeConfig())


@dataclass
class ApplicationProtectionAssetPolicyConfig:
    mode: str = ""


@dataclass
class ApplicationProtectionConnectorConfig:
    enabled: bool | None = None
    min_confidence: float | None = None
    guardrail: PerConnectorGuardrailConfig = field(default_factory=PerConnectorGuardrailConfig)
    asset_policy: ApplicationProtectionAssetPolicyConfig = field(
        default_factory=ApplicationProtectionAssetPolicyConfig,
    )


@dataclass
class ApplicationProtectionConfig:
    # Automatic activation writes into third-party agent configuration. Keep
    # it opt-in so upgrades preserve the pre-feature unmanaged behavior.
    enabled: bool = False
    min_confidence: float = 0.80
    remove_when_gone: bool = False
    gone_after_min: int = 60
    include_connectors: list[str] = field(default_factory=list)
    exclude_connectors: list[str] = field(default_factory=list)
    guardrail: PerConnectorGuardrailConfig = field(
        default_factory=lambda: PerConnectorGuardrailConfig(mode="observe"),
    )
    asset_policy: ApplicationProtectionAssetPolicyConfig = field(
        default_factory=lambda: ApplicationProtectionAssetPolicyConfig(mode="observe"),
    )
    connectors: dict[str, ApplicationProtectionConnectorConfig] = field(default_factory=dict)

    def effective_enabled(self, connector: str) -> bool:
        if not self.enabled:
            return False
        pc = self._connector_override(connector)
        if pc is not None and pc.enabled is not None:
            return pc.enabled
        return True

    def effective_min_confidence(self, connector: str) -> float:
        pc = self._connector_override(connector)
        if pc is not None and pc.min_confidence is not None:
            return pc.min_confidence
        return self.min_confidence or 0.80

    def effective_guardrail_mode(self, connector: str) -> str:
        pc = self._connector_override(connector)
        if pc is not None and pc.guardrail.mode.strip():
            return pc.guardrail.mode.strip()
        if self.guardrail.mode.strip():
            return self.guardrail.mode.strip()
        return "observe"

    def effective_asset_policy_mode(self, connector: str) -> str:
        pc = self._connector_override(connector)
        if pc is not None and pc.asset_policy.mode.strip():
            return pc.asset_policy.mode.strip()
        if self.asset_policy.mode.strip():
            return self.asset_policy.mode.strip()
        return "observe"

    def allows_connector(self, connector: str) -> bool:
        name = _normalize_connector_key(connector)
        if not name:
            return False
        if any(_normalize_connector_key(c) == name for c in self.exclude_connectors):
            return False
        if not self.include_connectors:
            return True
        return any(_normalize_connector_key(c) == name for c in self.include_connectors)

    def _connector_override(self, connector: str) -> ApplicationProtectionConnectorConfig | None:
        key = self._connector_override_key(connector)
        return self.connectors[key] if key is not None else None

    def _connector_override_key(self, connector: str) -> str | None:
        """The key ``connectors`` holds ``connector``'s override under, as saved."""
        if not connector or not self.connectors:
            return None
        if self.connectors.get(connector) is not None:
            return connector
        want = _normalize_connector_key(connector)
        for name, entry in self.connectors.items():
            if entry is not None and _normalize_connector_key(name) == want:
                return name
        return None

    def validate(self) -> None:
        _validate_confidence("application_protection.min_confidence", self.min_confidence)
        if self.gone_after_min < 0:
            raise ValueError("application_protection.gone_after_min must be >= 0")
        _validate_connector_name_list(
            "application_protection.include_connectors",
            self.include_connectors,
        )
        _validate_connector_name_list(
            "application_protection.exclude_connectors",
            self.exclude_connectors,
        )
        try:
            _validate_guardrail_mode(self.guardrail.mode)
            _validate_guardrail_hook_fail_mode(self.guardrail.hook_fail_mode)
            if self.guardrail.hilt is not None:
                _validate_guardrail_min_severity(self.guardrail.hilt.min_severity)
            _validate_asset_policy_mode(self.asset_policy.mode)
        except ValueError as exc:
            raise ValueError(f"application_protection: {exc}") from exc
        _reject_guardrail_level_overlay("application_protection.guardrail", self.guardrail)
        seen: dict[str, str] = {}
        for name in sorted(self.connectors):
            if not name.strip():
                raise ValueError("application_protection.connectors: empty connector name is not allowed")
            norm = _normalize_connector_key(name)
            if norm in seen:
                raise ValueError(
                    f"application_protection.connectors: {seen[norm]!r} and "
                    f"{name!r} refer to the same connector {norm!r}; keep only one"
                )
            seen[norm] = name
            pc = self.connectors[name]
            if pc.min_confidence is not None:
                _validate_confidence(
                    f"application_protection.connectors[{name!r}].min_confidence",
                    pc.min_confidence,
                )
            try:
                _validate_guardrail_mode(pc.guardrail.mode)
                _validate_guardrail_hook_fail_mode(pc.guardrail.hook_fail_mode)
                if pc.guardrail.hilt is not None:
                    _validate_guardrail_min_severity(pc.guardrail.hilt.min_severity)
                _validate_asset_policy_mode(pc.asset_policy.mode)
            except ValueError as exc:
                raise ValueError(f"application_protection.connectors[{name!r}]: {exc}") from exc
            _reject_guardrail_level_overlay(f"application_protection.connectors[{name!r}].guardrail", pc.guardrail)


def _reject_guardrail_level_overlay(path: str, overlay: PerConnectorGuardrailConfig) -> None:
    """Refuse ``block_at`` / ``alert_at`` in an application_protection overlay.

    The overlay shares :class:`PerConnectorGuardrailConfig` with
    ``guardrail.connectors``, but the gateway reads tool-call levels only
    from ``guardrail`` and ``guardrail.connectors``, so accepting them here
    would silently do nothing. Mirrors Go ``rejectGuardrailLevelOverlay``.
    """
    for key in ("block_at", "alert_at"):
        if str(getattr(overlay, key, "") or "").strip():
            raise ValueError(
                f"{path}: {key} is not supported in application_protection; the gateway reads it only "
                f"from guardrail.{key} and guardrail.connectors.<name>.{key}"
            )


def _validate_confidence(path: str, value: float) -> None:
    if value < 0 or value > 1:
        raise ValueError(f"{path} must be between 0 and 1")


def _validate_connector_name_list(path: str, names: list[str]) -> None:
    seen: dict[str, str] = {}
    for name in names:
        if not str(name).strip():
            raise ValueError(f"{path}: empty connector name is not allowed")
        norm = _normalize_connector_key(str(name))
        if norm in seen:
            raise ValueError(f"{path}: {seen[norm]!r} and {name!r} refer to the same connector {norm!r}; keep only one")
        seen[norm] = str(name)


def _normalize_connector_key(name: str | None) -> str:
    n = (name or "").strip().lower()
    if n in {"claude-code", "claude_code"}:
        return "claudecode"
    return n


@dataclass
class Config:
    data_dir: str = ""
    # Unified v5 LLM configuration. Every LLM-using component resolves
    # its effective settings via :meth:`resolve_llm`. See
    # :class:`LLMConfig` for the model-string conventions.
    llm: LLMConfig = field(default_factory=LLMConfig)
    # DEPRECATED (v<5): migrated into ``llm`` at load time. Kept for
    # back-compat round-tripping only.
    default_llm_api_key_env: str = ""
    default_llm_model: str = ""
    audit_db: str = ""
    quarantine_dir: str = ""
    plugin_dir: str = ""
    policy_dir: str = ""
    environment: str = ""
    tenant_id: str = ""
    workspace_id: str = ""
    deployment_mode: str = ""
    discovery_source: str = ""
    claw: ClawConfig = field(default_factory=ClawConfig)
    acp: ACPConfig = field(default_factory=ACPConfig)
    inspect_llm: InspectLLMConfig = field(default_factory=InspectLLMConfig)
    cisco_ai_defense: CiscoAIDefenseConfig = field(default_factory=CiscoAIDefenseConfig)
    scanners: ScannersConfig = field(default_factory=ScannersConfig)
    # sandbox: (openshell: before config_version 10, mapped at load).
    sandbox: SandboxConfig = field(default_factory=SandboxConfig)
    watch: WatchConfig = field(default_factory=WatchConfig)
    firewall: FirewallConfig = field(default_factory=FirewallConfig)
    guardrail: GuardrailConfig = field(default_factory=GuardrailConfig)
    gateway: GatewayConfig = field(default_factory=GatewayConfig)
    # config_version 9: admission replaces data.json.
    admission: AdmissionConfig = field(default_factory=AdmissionConfig)
    asset_policy: AssetPolicyConfig = field(default_factory=AssetPolicyConfig)
    registries: RegistriesConfig = field(default_factory=RegistriesConfig)
    webhooks: list[WebhookConfig] = field(default_factory=list)
    # Per-connector observability routing (D5b). Empty/absent preserves the
    # legacy global-only behavior; resolution goes through
    # :class:`ObservabilityConfig` resolvers, never by reading the map directly.
    observability: ObservabilityConfig = field(default_factory=ObservabilityConfig)
    _loaded_authoritative_dicts: dict[str, dict[str, Any]] = field(default_factory=dict, repr=False, compare=False)
    # Loaded raw values of _OWNED_NESTED_KEYS paths (absent = key not in
    # the file at load). Lets the merge distinguish "this process loaded
    # a value and deliberately cleared it" (drop the on-disk key) from
    # "this process never saw a value" (a concurrent writer added one —
    # preserve it). Parity with _loaded_authoritative_dicts for the
    # dict-shaped authoritative paths.
    _loaded_owned_nested_values: dict[str, Any] = field(default_factory=dict, repr=False, compare=False)
    # Exact source version observed by load(). Ordinary saves of an already-v8
    # document must never serialize the legacy audit_db/otel model over
    # the canonical observability graph.
    _source_config_version: int = field(default=0, repr=False, compare=False)
    # config_generation of the config.yaml bytes load() read, -1 when not
    # known (_generation_of_loaded_text). Audit rows of a decision made on
    # this config name it (r103 GAP-0021).
    _loaded_generation: int = field(default=-1, repr=False, compare=False)
    _loaded_v8_modeled_snapshot: dict[str, Any] = field(default_factory=dict, repr=False, compare=False)
    ai_discovery: AIDiscoveryConfig = field(default_factory=AIDiscoveryConfig)
    application_protection: ApplicationProtectionConfig = field(default_factory=ApplicationProtectionConfig)
    emergency_stop: EmergencyStopConfig = field(default_factory=EmergencyStopConfig)
    notifications: NotificationsConfig = field(default_factory=lambda: NotificationsConfig())
    routing: RoutingConfig = field(default_factory=RoutingConfig)
    fleet: FleetConfig = field(default_factory=FleetConfig)
    # substrate: (DefenseClaw on Agent Substrate); off by default.
    substrate: SubstrateConfig = field(default_factory=SubstrateConfig)
    llm_providers: LLMProvidersConfig = field(default_factory=LLMProvidersConfig)
    update: UpdateConfig = field(default_factory=UpdateConfig)
    # The unified decision model (decision_model:); off by default.
    decision_model: DecisionModelConfig = field(default_factory=DecisionModelConfig)
    # enterprise.sandbox.openshell as loaded (config_version 9: enterprise.openshell).
    # Load only: Python never writes the
    # enterprise block (the lifecycle owns it), so saves leave it alone.
    enterprise_openshell: EnterpriseOpenShellConfig = field(
        default_factory=EnterpriseOpenShellConfig, repr=False, compare=False
    )
    enterprise_cowork_vm_sensor: EnterpriseCoworkVMSensorConfig = field(
        default_factory=EnterpriseCoworkVMSensorConfig, repr=False, compare=False
    )
    # enterprise.profile as loaded ("" when unset). Load only, like
    # enterprise_openshell; managed_outside_secure_client reads it.
    enterprise_profile: str = field(default="", repr=False, compare=False)

    def managed_outside_secure_client(self) -> bool:
        """Whether this is a managed deployment outside Secure Client (the standalone profile).

        There the hook fail mode is the administrator's: an explicit value
        wins and an unset one is closed (owner decision 2026-10-20), and the
        managed hooks block a call they cannot check through the connector's
        native deny, so no connector is lowered to an upstream fail-open.
        """
        from defenseclaw import config_writer

        if not (
            _is_managed_enterprise_mode(self.deployment_mode)
            or _is_managed_enterprise_mode(os.environ.get(DEPLOYMENT_MODE_ENV))
        ):
            return False
        if config_writer.machine_managed_standalone():
            return True
        return config_writer._standalone_profile({"enterprise": {"profile": self.enterprise_profile}})

    # -- Claw-mode path resolution (mirrors claw.go) --

    def claw_home_dir(self) -> str:
        return connector_paths.connector_home(
            self.active_connector(),
            openclaw_home=self.claw.home_dir,
            workspace_dir=self.connector_workspace_dir(),
        )

    def connector_workspace_dir(self) -> str:
        """Return the explicitly pinned connector workspace, if any."""
        raw = (self.claw.workspace_dir or "").strip()
        if not raw:
            return ""
        raw = _expand(raw)
        try:
            return str(Path(raw).expanduser().resolve(strict=False))
        except OSError:
            return os.path.abspath(raw)

    def __post_init__(self) -> None:
        # Guardrail resolvers use the owning config's policy directory and
        # automatic-protection overlay without keeping the whole config alive.
        import weakref

        try:
            object.__setattr__(self.guardrail, "_owner", weakref.ref(self))
        except (AttributeError, TypeError):  # a test double without attributes
            pass

    def active_connector(self) -> str:
        """Return the canonical connector name for this config.

        Mirrors ``Config.activeConnector`` in claw.go: precedence is
        ``guardrail.connector`` → configured ``claw.mode`` → the roster,
        whitespace-trimmed and lowercased. An unconfigured install returns
        ``""``. Public so cmd_doctor /
        cmd_uninstall can answer "which framework is this install
        running against?" without recomputing the rule.
        """
        if not self.has_connector_configured():
            return ""
        if self.guardrail.connector.strip():
            return connector_paths.normalize(self.guardrail.connector)
        if self.guardrail.connectors:
            roster = sorted(
                {connector_paths.normalize(name) for name in self.guardrail.connectors if name.strip()}
            )
            if roster:
                mode = connector_paths.normalize(self.claw.mode)
                return mode if mode in roster else roster[0]
        if self.claw.mode.strip():
            return connector_paths.normalize(self.claw.mode)
        return ""

    def effective_webhooks(self, connector: str = "") -> list[WebhookConfig]:
        """Resolve which webhooks ``connector``'s events route to (D5b).

        Per-connector override (``observability.connectors[connector].webhooks``)
        wins; otherwise inherit the global ``webhooks:`` list. Convenience
        wrapper around :meth:`ObservabilityConfig.effective_webhooks` that
        supplies ``self.webhooks`` as the global fallback.
        """
        return self.observability.effective_webhooks(connector, self.webhooks)

    def has_connector_configured(self) -> bool:
        """Return True when the config selects a connector.

        Distinguishes a genuinely unconfigured install — every connector
        marker empty, e.g. after ``setup remove`` clears the last one
        (which persists ``claw.mode: ''``) — from a single-connector
        OpenClaw install or a legacy remote OpenClaw fleet. The shared
        list/scan resolver uses this to avoid fabricating a phantom agent
        when nothing is set up.

        A *missing* config file or claw block loads ``claw.mode`` as the
        ``"openclaw"`` default (``config.load``). With a loopback gateway,
        that reports True only where OpenClaw is installed. A remote fleet
        host also keeps the legacy connector (GAP-0568,
        :func:`_mark_openclaw_not_installed`).
        """
        if any(name.strip() for name in self.guardrail.connectors) or self.guardrail.connector.strip():
            return True
        if getattr(self, "_openclaw_not_installed", False) and openclaw_only_implied(self):
            return False
        return bool(self.claw.mode.strip())

    def active_connectors(self) -> list[str]:
        """Return the full resolved set of connector names, sorted.

        Mirrors ``Config.activeConnectors`` in claw.go and is additive
        over :meth:`active_connector`: when the multi-connector
        ``guardrail.connectors`` map is populated its (normalized) keys
        drive the set; otherwise it is the single :meth:`active_connector`
        value, so the legacy single-connector behavior is preserved. The
        multi-connector boot loop iterates this list while existing
        single-connector callers keep using :meth:`active_connector`.

        When nothing is configured (:meth:`has_connector_configured` is
        False) this returns an empty list rather than flooring to
        ``["openclaw"]`` — callers that fan out over connectors (``status``,
        ``aibom``, the shared list/scan resolver) then render an explicit
        "no connector configured" empty state instead of a phantom
        openclaw. :meth:`active_connector` also returns ``""`` so path
        resolution does not invent an agent.
        """
        if self.guardrail.connectors:
            # Dedupe after normalization so two alias keys (e.g. "claude-code"
            # and "claudecode") can never make the boot loop iterate the same
            # connector twice. validate() rejects such configs at load, but
            # this stays robust for any caller that bypasses validation.
            names = sorted({connector_paths.normalize(name) for name in self.guardrail.connectors if name.strip()})
            if names:
                return names
        if not self.has_connector_configured():
            return []
        return [self.active_connector()]

    def policy_connectors(self) -> list[str]:
        """Return the connectors whose rule packs and hook config DefenseClaw serves.

        Mirrors ``Config.PolicyConnectors`` in internal/config/openshell.go:
        :meth:`active_connectors` plus every harness enabled for OpenShell
        sandboxes (``sandbox.harnesses``), which can run in a sandbox without
        being installed on the host. Normalized, deduplicated and sorted. Use
        it for rule packs and hook config only; roster, status and inventory
        surfaces keep using :meth:`active_connectors`.
        """
        names = set(self.active_connectors())
        sandbox = getattr(self, "sandbox", None)
        for harness in getattr(sandbox, "harnesses", None) or []:
            if str(harness).strip():
                names.add(connector_paths.normalize(str(harness)))
        return sorted(names)

    def skill_dirs(self, connector: str | None = None) -> list[str]:
        """Return skill directories for a connector.

        Polymorphic — when ``guardrail.connector`` is set, the
        connector-specific layout (for Codex, project and personal
        ``.agents/skills`` layers) is
        returned; an unconfigured install has no agent paths.

        ``connector`` overrides the resolved connector so multi-connector
        callers (e.g. the TUI catalog focus selector via
        ``skill list --connector <name>``) can list a non-primary
        connector's directories. Defaults to :meth:`active_connector`.
        """
        return connector_paths.skill_dirs(
            connector or self.active_connector(),
            openclaw_home=self.claw.home_dir,
            openclaw_config=self.claw.config_file,
            workspace_dir=self.connector_workspace_dir(),
        )

    def skill_write_dirs(self, connector: str | None = None) -> list[str]:
        """Return native skill install targets for a connector.

        This is intentionally separate from discovery precedence. Amp, for
        example, discovers multiple compatibility/plugin roots but writes only
        to the pinned workspace or the explicit user-global AgentSkills root.
        """

        return connector_paths.skill_write_dirs(
            connector or self.active_connector(),
            openclaw_home=self.claw.home_dir,
            openclaw_config=self.claw.config_file,
            workspace_dir=self.connector_workspace_dir(),
        )

    def plugin_dirs(self, connector: str | None = None) -> list[str]:
        """Return plugin/extension directories for a connector.

        See :meth:`skill_dirs` for dispatch semantics and the
        ``connector`` override used by multi-connector callers.
        """
        return connector_paths.plugin_dirs(
            connector or self.active_connector(),
            openclaw_home=self.claw.home_dir,
            workspace_dir=self.connector_workspace_dir(),
        )

    def mcp_servers(
        self,
        connector: str | None = None,
        *,
        infer_workspace_from_cwd: bool = False,
        diagnostic_sink: list[connector_paths.MCPSourceDiagnostic] | None = None,
    ) -> list[MCPServerEntry]:
        """Return MCP server registrations for a connector.

        For OpenClaw the lookup prefers ``openclaw config get
        mcp.servers`` and falls back to a direct ``openclaw.json`` parse.

        ``connector`` overrides the resolved connector (used by
        ``mcp list --connector <name>`` for multi-connector focus);
        defaults to :meth:`active_connector`.

        ``infer_workspace_from_cwd`` lets an interactive command treat its
        cwd as the project when ``claw.workspace_dir`` is unpinned. Off by
        default so gateway/daemon callers keep reading only what an
        operator explicitly pinned.
        """
        return connector_paths.mcp_servers(
            connector or self.active_connector(),
            openclaw_config=self.claw.config_file,
            workspace_dir=self.connector_workspace_dir(),
            openclaw_bin_resolver=openclaw_bin,
            infer_workspace_from_cwd=infer_workspace_from_cwd,
            diagnostic_sink=diagnostic_sink,
        )

    def mcp_source_locations(
        self,
        connector: str | None = None,
        *,
        infer_workspace_from_cwd: bool = False,
    ) -> list[str]:
        """Return the locations :meth:`mcp_servers` would consult."""

        return connector_paths.mcp_source_locations(
            connector or self.active_connector(),
            openclaw_config=self.claw.config_file,
            workspace_dir=self.connector_workspace_dir(),
            infer_workspace_from_cwd=infer_workspace_from_cwd,
        )

    def installed_skill_candidates(self, skill_name: str) -> list[str]:
        name = skill_name
        if "/" in name:
            name = name.rsplit("/", 1)[-1]
        name = name.lstrip("@")
        return [os.path.join(d, name) for d in self.skill_dirs()]

    def resolve_llm(self, path: str = "") -> LLMConfig:
        """Return the effective LLMConfig for the given component path.

        Mirrors ``Config.ResolveLLM`` in internal/config/config.go. The
        ``path`` selects which per-component override block to layer on
        top of ``self.llm``. Supported paths:

        * ``""``                 — the top-level block as-is
        * ``"scanners.mcp"``     — ``scanners.mcp_scanner.llm``
        * ``"scanners.skill"``   — ``scanners.skill_scanner.llm``
        * ``"scanners.plugin"``  — ``scanners.plugin_llm``
        * ``"guardrail"``        — ``guardrail.llm``
        * ``"guardrail.judge"``  — ``guardrail.judge.llm``

        Merge rules: every non-empty scalar on the override wins. An
        empty ``model`` inherits from the top level, then from the
        ``DEFENSECLAW_LLM_MODEL`` environment variable, then from the
        legacy ``default_llm_model`` field. The returned
        :class:`LLMConfig` is the single source of truth for LLM
        settings — callers MUST NOT read the deprecated
        ``inspect_llm``, ``default_llm_*``, or legacy
        ``guardrail.model``/``guardrail.api_key_env`` directly.
        """
        out = replace(self.llm)
        override: LLMConfig
        if path == "":
            override = LLMConfig()
        elif path == "scanners.mcp":
            override = self.scanners.mcp_scanner.llm
        elif path == "scanners.skill":
            override = self.scanners.skill_scanner.llm
        elif path == "scanners.plugin":
            override = self.scanners.plugin_llm
        elif path == "guardrail":
            override = self.guardrail.llm
        elif path == "guardrail.judge":
            override = self.guardrail.judge.llm
        else:
            _log.warning("config: resolve_llm called with unknown path %r", path)
            override = LLMConfig()

        if override.model:
            out.model = override.model
        if override.provider:
            # A role naming another provider and no instance of its own does
            # not inherit the custom instance binding (GAP-2379); Go ResolveLLM
            # applies the same rule.
            role_provider = override.provider.strip().lower()
            if (
                not override.instance_name
                and role_provider != "custom"
                and role_provider != (out.provider or "").strip().lower()
            ):
                out.instance_name = ""
            out.provider = override.provider
        if override.api_key:
            out.api_key = override.api_key
        if override.api_key_env:
            out.api_key_env = override.api_key_env
        if override.base_url:
            out.base_url = override.base_url
        if override.timeout > 0:
            out.timeout = override.timeout
        if override.max_retries > 0:
            out.max_retries = override.max_retries
        if override.region:
            out.region = override.region
        if override.instance_name:
            out.instance_name = override.instance_name
        if override.bedrock is not None:
            out.bedrock = override.bedrock
        if override.vertex is not None:
            out.vertex = override.vertex
        if override.azure is not None:
            out.azure = override.azure
        if override.tls is not None:
            out.tls = override.tls

        if not out.model:
            env_model = os.environ.get(DEFENSECLAW_LLM_MODEL_ENV, "").strip()
            if env_model:
                out.model = env_model

        # Pre-v5 fallbacks (migration residue).
        if not out.model and self.default_llm_model:
            out.model = self.default_llm_model
        if not out.api_key_env and self.default_llm_api_key_env:
            out.api_key_env = self.default_llm_api_key_env

        # If the resolved config references a named custom-provider
        # instance, layer the overlay's defaults UNDER what the role
        # already set. Operator-level overrides on the role always
        # win — instance overlays only fill in blanks. Imported lazily
        # so the loader stays cheap when no custom providers are in
        # play (the common case).
        if out.instance_name:
            try:
                from defenseclaw import derived_providers

                _apply_instance_overlay(out, self.data_dir, derived_providers.configured_providers(self))
            except Exception:  # pragma: no cover - defensive
                # Overlay merge must never take config loading offline.
                _log.warning(
                    "config: failed to apply custom-provider overlay for %r",
                    out.instance_name,
                )

        _maybe_warn_unknown_provider(out.provider_prefix(), path, out.instance_name)
        return out

    def resolved_default_llm_api_key(self) -> str:
        """DEPRECATED. Use ``Config.resolve_llm(path).resolved_api_key()``.

        Retained for back-compat with pre-v5 callers; delegates to
        :meth:`resolve_llm` so behavior stays in sync.
        """
        return self.resolve_llm("").resolved_api_key()

    def effective_inspect_llm(self) -> InspectLLMConfig:
        """DEPRECATED. Use ``Config.resolve_llm(path)`` directly.

        Returns an :class:`InspectLLMConfig`-shaped object for legacy
        callers that haven't migrated to :class:`LLMConfig` yet.
        """
        base = self.resolve_llm("")
        llm = replace(self.inspect_llm)
        if not llm.model:
            llm.model = base.model
        if not llm.provider:
            llm.provider = base.provider
        if not llm.api_key:
            llm.api_key = base.api_key
        if not llm.api_key_env:
            llm.api_key_env = base.api_key_env
        if not llm.base_url:
            llm.base_url = base.base_url
        if llm.timeout == 0 or llm.timeout == 30:
            llm.timeout = base.effective_timeout()
        if llm.max_retries == 0 or llm.max_retries == 3:
            llm.max_retries = base.effective_max_retries()
        return llm

    def check_saveable(self) -> None:
        """Raise ConfigUnparseableError when a save would be refused because
        config.yaml on disk no longer parses (GAP-0370); a missing file is fine."""
        path = str(config_path_for_data_dir(self.data_dir))
        try:
            with open(path, "rb") as handle:
                current = handle.read()
        except FileNotFoundError:
            return
        _existing_document_for_save(path, current)

    def decide(self, *paths: str) -> None:
        """Name config keys the next :meth:`save` writes as the caller's
        decision, also when the value written equals the one on disk.

        A save over the pre-1.0.4 default preset keeps its balanced MCP
        compatibility only for the MCP severities no decided or changed key
        covers (GAP-1488, ``config_writer._keep_chosen_admission``), so an
        explicit quarantine is never compiled as a warning.
        """
        self.__dict__.setdefault("_decided_paths", []).extend(paths)

    def save(
        self,
        *,
        actor: str | None = None,
        reason: str = "",
        check_candidate: Callable[[str, bytes], None] | None = None,
    ) -> Any:
        """Persist this :class:`Config` through the single config writer.

        Only modeled values that changed since load are applied to the file
        on disk, so the Go-owned observability graph and anything this
        dataclass does not model stay as they are; comments and key order
        are kept where the comment-preserving patcher can express the edit.
        The writer locks ``config.yaml.lock``, validates the candidate with
        the canonical validator, replaces the file durably and advances
        ``config.generation.json``. ``actor`` defaults to ``cli:<os user>``.
        ``check_candidate`` inspects the final bytes under the writer lock and
        may refuse the write. Returns the writer's :class:`~defenseclaw.config_writer.WriteResult`.
        """
        path = str(config_path_for_data_dir(self.data_dir))
        try:
            return self._write(path, actor=actor, reason=reason, check_candidate=check_candidate)
        except ConfigSaveError:
            raise
        except OSError as exc:
            if exc.errno is None:
                # A refusal (a managed_enterprise change without admin
                # rights), not a failed write: keep its own error.
                raise
            raise ConfigSaveError(path, exc) from exc

    def save_verified(self, verify: Callable[[str], None], *, actor: str | None = None, reason: str = "") -> Any:
        """Persist, verify the exact written generation, and roll back on failure.

        Verification runs while the writer lock is held. If it fails, the
        prior document is restored (as a new generation) before the original
        error is re-raised.
        """
        path = str(config_path_for_data_dir(self.data_dir))
        previous_source_version = self._source_config_version
        previous_snapshot = copy.deepcopy(self._loaded_v8_modeled_snapshot)
        try:
            return self._write(path, actor=actor, reason=reason, verify=verify)
        except Exception:
            self._source_config_version = previous_source_version
            self._loaded_v8_modeled_snapshot = previous_snapshot
            raise

    def _save_locked(self, path: str) -> Any:
        """Persist while the caller already holds :func:`locked_config_yaml`."""
        return self._write(path)

    def _write(
        self,
        path: str,
        *,
        actor: str | None = None,
        reason: str = "",
        verify: Callable[[str], None] | None = None,
        check_candidate: Callable[[str, bytes], None] | None = None,
    ) -> Any:
        from defenseclaw import config_writer

        dataclass_data = _config_to_dict(self)
        decided = self.__dict__.pop("_decided_paths", [])

        def mutate(current: bytes, source_name: str) -> tuple[bytes, list[str]]:
            merged = self._merged_document(path, dataclass_data, current)
            expanded = _expand_home_policy_dir(merged)
            if expanded:
                self.policy_dir = expanded
            _assert_config_write_allowed(path, merged, actor)
            candidate = config_writer.render_document(current, merged, source_name)
            return candidate, config_writer.diff_documents(current, candidate)

        result = config_writer.write_with(
            mutate,
            actor or config_writer.current_actor(config_writer.ACTOR_PREFIX_CLI),
            reason or "config save",
            path=path,
            verify=verify,
            decided=decided,
            check_candidate=check_candidate,
        )
        # The admission pins the writer added (GAP-1488) go into this Config
        # too, so it reads as the file it wrote.
        for parts, value in result.pins.items():
            self.admission.mcp.actions[parts[-1]] = value
            written = dataclass_data.setdefault("admission", {}).setdefault("mcp", {}).setdefault("actions", {})
            written[parts[-1]] = value
        if self._source_config_version == 0:
            self._source_config_version = new_config_version()
        self._loaded_v8_modeled_snapshot = copy.deepcopy(dataclass_data)
        return result

    def _merged_document(self, path: str, dataclass_data: dict[str, Any], current: bytes) -> dict[str, Any]:
        """The on-disk document (``current``) with this Config's changed modeled values."""

        version = self._source_config_version
        baseline = self._loaded_v8_modeled_snapshot
        if version == 0 and not os.path.lexists(path):
            # A programmatically constructed Config with no source file is a
            # fresh target configuration, not a legacy document. Use the
            # canonical defaults as its structural baseline so explicit
            # caller choices are persisted while removed v7 fields remain
            # excluded. Existing unversioned/v7 files still fail closed below.
            version = new_config_version()
            baseline = _config_to_dict(default_config())
        if not is_current_schema(version):
            raise ConfigVersionError(
                "This configuration was written by an older DefenseClaw"
                " — run 'defenseclaw migrate' first."
            )
        existing = _existing_document_for_save(path, current)
        on_disk = sandbox_keys.document_config_version(existing)
        if on_disk >= CONFIG_VERSION_V9 and on_disk != version and is_current_schema(on_disk):
            # config.yaml was migrated (or moved back) since this Config was
            # loaded: the save keeps the shape the file has now.
            version = on_disk
        # Lists are replaced as a unit by the modeled delta. If another
        # process changed registry sources after this Config was loaded, a
        # whole-list save would silently discard that process's source.
        from dataclasses import asdict

        from defenseclaw.config_writer import ConfigConflictError

        baseline_sources = baseline.get("registries", {}).get("sources", [])
        edited_sources = dataclass_data.get("registries", {}).get("sources", [])
        if edited_sources != baseline_sources:
            disk_sources = asdict(_merge_registries(existing.get("registries")))["sources"]
            if disk_sources != baseline_sources:
                raise ConfigConflictError(
                    "registries.sources changed since it was loaded; reload config.yaml and retry"
                )
        # Load already moved a retired connector ID in memory; apply the same
        # rename to the on-disk document so any save persists it.
        legacy_connector.migrate_raw_config(existing, path)
        _drop_retired_connector_settings(existing, path)
        if version < sandbox_keys.CONFIG_VERSION_V10:
            # The model is the config_version 10 shape; a v9 file keeps its
            # openshell: block (Go configwrite sandboxChangePath).
            dataclass_data = sandbox_keys.map_sandbox_document_to_v9(dataclass_data)
            baseline = sandbox_keys.map_sandbox_document_to_v9(baseline)
        merged = _merge_v8_modeled_changes(
            existing,
            dataclass_data,
            _baseline_with_default_asset_policy(_baseline_keeping_migrated_llm_slots(dataclass_data, baseline)),
        )
        merged["config_version"] = version
        merged.setdefault("observability", {})
        # The Go runtime requires an explicit profile selector whenever ACP is
        # enabled. A literal ``default`` value otherwise looks unchanged from
        # the Python dataclass baseline and can disappear during the modeled
        # v8 merge even though enabling ACP changed the field's obligation.
        if self.acp.enabled:
            acp_document = merged.setdefault("acp", {})
            if not isinstance(acp_document, dict):
                raise ConfigVersionError("acp must be a mapping")
            acp_document["default_profile"] = self.acp.default_profile
        if version >= CONFIG_VERSION_V9:
            _project_v9_modeled_keys(merged)
            section = merged.get(sandbox_keys.sandbox_section_key(merged))
            if isinstance(section, dict):
                section.pop("middleware", None)
        return merged


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


@contextmanager
def locked_config_yaml(path: str):
    """Hold the config writer lock for a read/merge/write cycle.

    It is the same ``config.yaml.lock`` the writer (``config_writer``) and
    the Go ``configwrite`` package take, and it is reentrant in this thread,
    so a ``Config.save`` inside the block joins it instead of waiting.
    """
    from defenseclaw import config_writer

    config_writer.refuse_when_managed(path)
    with config_writer.hold_lock(path, timeout_s=None):
        yield


def write_config_yaml_secure(path: str, data: dict[str, Any], *, actor: str | None = None, reason: str = "") -> Any:
    """Write a whole config document through the single writer.

    The document is validated before the write and the generation advances;
    comments are kept where the patcher can express the change.
    """
    from defenseclaw import config_writer

    _assert_config_write_allowed(path, data, actor)

    def mutate(current: bytes, source_name: str) -> tuple[bytes, list[str]]:
        document = data
        if not current.strip() and "config_version" not in document:
            # A writer creating config.yaml writes a current-schema document.
            document = {"config_version": new_config_version(), **document}
            document.setdefault("observability", {})
        candidate = config_writer.render_document(current, document, source_name)
        return candidate, config_writer.diff_documents(current, candidate)

    return config_writer.write_with(
        mutate,
        actor or config_writer.current_actor(config_writer.ACTOR_PREFIX_CLI),
        reason or "config write",
        path=path,
    )


def _project_v9_modeled_keys(merged: dict[str, Any]) -> None:
    """Write v8-modeled fields a caller changed in their config_version 9 keys.

    Setup commands that still set the v8 comma-separated
    ``scanners.mcp_scanner.analyzers`` string would otherwise write a value
    config_version 9 rejects. This maps it the way the Go migration does; it
    goes away as each caller moves to the v9 list.
    """
    scanners = merged.get("scanners")
    if not isinstance(scanners, dict):
        return
    mcp = scanners.get("mcp_scanner")
    if isinstance(mcp, dict):
        if isinstance(mcp.get("analyzers"), str):
            items = [a.strip().lower() for a in mcp["analyzers"].split(",") if a.strip()]
            rest = [a for a in dict.fromkeys(items) if a != "auto"]
            if "auto" in items and rest and "yara" not in rest:
                rest.insert(0, "yara")
            mcp["analyzers"] = rest


def _llm_is_empty(d: dict[str, Any] | None) -> bool:
    if not d:
        return True
    return not any(
        (
            d.get("model"),
            d.get("provider"),
            d.get("api_key"),
            d.get("api_key_env"),
            d.get("base_url"),
            d.get("timeout", 0),
            d.get("max_retries", 0),
            d.get("region"),
            d.get("instance_name"),
            d.get("bedrock"),
            d.get("vertex"),
            d.get("azure"),
            d.get("tls"),
        )
    )


def _strip_empty_llm(parent: dict[str, Any] | None, key: str = "llm") -> None:
    """Drop an empty ``llm:`` sub-block so YAML stays minimal. Mirrors
    Go's ``yaml:"llm,omitempty"`` for nested LLMConfig structs.

    Also prunes provider-typed sub-blocks (``bedrock`` / ``vertex`` /
    ``azure`` / ``tls``) that carry only default/empty values so a
    freshly initialised but unused regional config does not bloat the
    YAML.
    """
    if not parent:
        return
    llm = parent.get(key)
    if isinstance(llm, dict):
        # First sweep: drop sub-blocks that are None or all-default.
        if llm.get("bedrock") is None or _is_default_bedrock(llm.get("bedrock")):
            llm.pop("bedrock", None)
        if llm.get("vertex") is None or _is_default_vertex(llm.get("vertex")):
            llm.pop("vertex", None)
        if llm.get("azure") is None or _is_default_azure(llm.get("azure")):
            llm.pop("azure", None)
        if llm.get("tls") is None or _is_default_tls(llm.get("tls")):
            llm.pop("tls", None)
    if _llm_is_empty(llm):
        parent.pop(key, None)


def _is_default_bedrock(d: Any) -> bool:
    if not isinstance(d, dict):
        return True
    if d.get("auth_mode", "api_key") != "api_key":
        return False
    for field_name in (
        "region",
        "access_key_env",
        "secret_key_env",
        "session_token_env",
        "profile_name",
        "inference_profile",
    ):
        if d.get(field_name):
            return False
    aliases = d.get("deployment_aliases") or {}
    if isinstance(aliases, dict) and aliases:
        return False
    return True


def _is_default_vertex(d: Any) -> bool:
    if not isinstance(d, dict):
        return True
    if d.get("auth_mode", "service_account") != "service_account":
        return False
    if (d.get("service_account_json_env") or "GOOGLE_APPLICATION_CREDENTIALS") != "GOOGLE_APPLICATION_CREDENTIALS":
        return False
    for field_name in ("project_id", "region"):
        if d.get(field_name):
            return False
    return True


def _is_default_azure(d: Any) -> bool:
    if not isinstance(d, dict):
        return True
    if d.get("auth_mode", "api_key") != "api_key":
        return False
    if (d.get("api_version") or "2024-10-21") != "2024-10-21":
        return False
    if d.get("endpoint"):
        return False
    aliases = d.get("deployment_aliases") or {}
    if isinstance(aliases, dict) and aliases:
        return False
    return True


def _is_default_tls(d: Any) -> bool:
    if not isinstance(d, dict):
        return True
    return not d.get("ca_cert_pem") and not d.get("insecure_skip_verify")


def _config_to_dict(cfg: Config) -> dict[str, Any]:
    """Serialize Config to a dict suitable for YAML."""
    from dataclasses import asdict

    d = asdict(cfg)
    d.pop("_loaded_authoritative_dicts", None)
    d.pop("_loaded_owned_nested_values", None)
    d.pop("_source_config_version", None)
    d.pop("_loaded_generation", None)
    d.pop("_loaded_v8_modeled_snapshot", None)
    d.pop("enterprise_openshell", None)
    d.pop("enterprise_cowork_vm_sensor", None)
    if d["cisco_ai_defense"]["config_poll_interval_seconds"] is None:
        d["cisco_ai_defense"].pop("config_poll_interval_seconds")
    gw = d.get("gateway")
    if gw and not gw.get("token"):
        gw.pop("token", None)
    if gw:
        config_reload = gw.get("config_reload")
        if isinstance(config_reload, dict):
            mode = _normalize_gateway_config_reload_mode(config_reload.get("mode"))
            if mode == "hot":
                gw.pop("config_reload", None)
            else:
                config_reload["mode"] = mode
    acp = d.get("acp")
    if isinstance(acp, dict):
        # Mirror Go's ``yaml:"profile,omitempty"``. An unset pin means "this
        # half is enabled, the pair decides the profile", and the canonical
        # schema's stable-name pattern rejects the empty string, so the key
        # has to be absent rather than blank.
        for section in ("clients", "agents", "bindings"):
            entries = acp.get(section)
            if not isinstance(entries, dict):
                continue
            for entry in entries.values():
                if isinstance(entry, dict) and not str(entry.get("profile", "")).strip():
                    entry.pop("profile", None)
        if (
            not acp.get("enabled")
            and not acp.get("clients")
            and not acp.get("agents")
            and not acp.get("bindings")
            and not acp.get("profiles")
        ):
            d.pop("acp", None)
    _strip_empty_llm(d, "llm")
    scanners = d.get("scanners") or {}
    _strip_empty_llm(scanners.get("skill_scanner"), "llm")
    _strip_empty_llm(scanners.get("mcp_scanner"), "llm")
    _serialize_v9_scanner_keys(scanners)
    if cfg._source_config_version != FIRST_CURRENT_CONFIG_VERSION:
        scanners.get("skill_scanner", {}).pop("virustotal_api_key", None)
    _strip_empty_llm(scanners, "plugin_llm")
    guardrail = d.get("guardrail") or {}
    # The public in-memory default remains "closed" for existing callers,
    # but an unset document must stay unset in the modeled save baseline.
    # Otherwise choosing "closed" in setup looks unchanged and is omitted.
    if isinstance(guardrail, dict) and not getattr(cfg.guardrail, "_hook_fail_mode_saved", False):
        guardrail.pop("hook_fail_mode", None)
    if isinstance(guardrail, dict) and not guardrail.get("allow_private_upstreams"):
        guardrail.pop("allow_private_upstreams", None)
    if not guardrail.get("detection_strategy_tool_result"):
        guardrail.pop("detection_strategy_tool_result", None)
    if guardrail.get("semantic_tool_result_threshold") is None:
        guardrail.pop("semantic_tool_result_threshold", None)
    _strip_unset_levels(guardrail)
    _strip_empty_llm(guardrail, "llm")
    _strip_empty_llm(guardrail.get("judge"), "llm")
    _serialize_v9_guardrail_keys(guardrail)
    # Mirror Go's ``yaml:",omitempty"`` on the hook-lane judge keys so a
    # config that never opted into the hook-lane judge stays
    # byte-identical after a load/save round-trip.
    judge = guardrail.get("judge")
    if isinstance(judge, dict):
        if not judge.get("hook_connectors"):
            judge.pop("hook_connectors", None)
        if not judge.get("hook_timeout"):
            judge.pop("hook_timeout", None)
        if not judge.get("intent_scope"):
            judge.pop("intent_scope", None)
        judge.pop("_max_parallel_explicit_zero", None)
        if not judge.get("max_parallel") and not cfg.guardrail.judge._max_parallel_explicit_zero:
            judge.pop("max_parallel", None)
        if not judge.get("extra_body"):
            judge.pop("extra_body", None)
    # Mirror Go's ``yaml:"connectors,omitempty"`` — drop the empty
    # per-connector overrides map so existing single-connector configs
    # stay byte-identical after a load/save round-trip. The block
    # reappears the moment an operator adds a connector override (e.g.
    # ``setup migrate-connectors``).
    #
    # Exception: if the map WAS populated at load and the caller has now
    # cleared it (e.g. ``setup remove`` collapsing the final
    # multi-connector entry back to the legacy singular shape), we must
    # emit an explicit empty ``connectors: {}`` so the v8 structural delta
    # clears the on-disk block instead of treating omission as no change.
    if isinstance(guardrail, dict) and not guardrail.get("connectors"):
        had_connectors = bool((getattr(cfg, "_loaded_authoritative_dicts", None) or {}).get("guardrail.connectors"))
        if had_connectors:
            guardrail["connectors"] = {}
        else:
            guardrail.pop("connectors", None)
    else:
        # Mirror Go's ``yaml:"enabled,omitempty"`` on the *bool: an unset
        # (None) per-connector enabled flag must not serialize as
        # ``enabled: null``. Drop it so a connector that was never
        # explicitly disabled stays byte-identical; an explicit
        # True/False round-trips verbatim.
        conns = guardrail.get("connectors")
        if isinstance(conns, dict):
            for entry in conns.values():
                if not isinstance(entry, dict):
                    continue
                if entry.get("enabled") is None:
                    entry.pop("enabled", None)
                if entry.get("hilt") is None:
                    entry.pop("hilt", None)
                _strip_unset_levels(entry)
                _serialize_v9_rules_scope(entry)
    _serialize_guardrail_profiles(cfg, guardrail)
    # Mirror the Go `yaml:"cooldown_seconds,omitempty"` tag: when the
    # operator hasn't set a cooldown (tri-state None), drop the key so
    # the YAML stays minimal and the gateway falls back to
    # ``webhookDefaultCooldown``. An explicit ``0`` or positive int is
    # kept verbatim.
    for wh in d.get("webhooks") or []:
        _strip_webhook_omitempty(wh)
    _prune_ai_runtime(d.get("ai_discovery"))
    _strip_ai_discovery_omitempty(d.get("ai_discovery"))
    if d.get("ai_discovery") == _disabled_ai_discovery_dict():
        d.pop("ai_discovery", None)
    if d.get("application_protection") == _default_application_protection_dict():
        d.pop("application_protection", None)
    else:
        _serialize_application_protection(cfg, d.get("application_protection"))
    if d.get("emergency_stop") == _default_emergency_stop_dict():
        d.pop("emergency_stop", None)
    # Mirror Go's ``yaml:"notifications,omitempty"`` — when the
    # block is at full defaults (master switch off, every category /
    # source still on, default throttles) drop it so legacy configs
    # that never opted in stay byte-identical after a load/save
    # round-trip. The block reappears the moment any field is
    # touched (e.g. ``setup notifications`` flipping ``enabled:
    # true``).
    notifications = d.get("notifications")
    # Go omits notifications.substrate at its defaults (both on).
    if isinstance(notifications, dict) and notifications.get("substrate") == {"asks": True, "task_end": True}:
        notifications.pop("substrate")
    if isinstance(notifications, dict) and notifications == _without_substrate(_default_notifications_dict()):
        d.pop("notifications", None)
    if d.get("asset_policy") == _default_asset_policy_dict():
        d.pop("asset_policy", None)
    else:
        _serialize_asset_policy_connectors(cfg, d.get("asset_policy"))
        _prune_v9_block(d["asset_policy"], "tool")
        _prune_asset_policy_rules(d["asset_policy"])
    for key in ("admission", "llm_providers", "update"):
        _prune_v9_block(d, key)
    # An untouched decision_model block (off, nothing set) is omitted so
    # configs from earlier releases stay byte-identical on a round trip.
    _prune_v9_block(d, "decision_model", drop_false=True)
    # Per-connector observability (D5b): drop the empty block (omitempty),
    # or serialize it with inherited (None) dimensions + webhook omitempty
    # stripped. Mirrors the asset_policy.connectors handling.
    _serialize_observability(cfg, d.get("observability"), d)
    # Drop the registries: block when no sources are configured so an
    # operator-untouched config stays byte-identical after a load/save
    # round-trip. The block reappears the moment any source is added.
    registries = d.get("registries")
    if isinstance(registries, dict):
        sources = registries.get("sources") or []
        if not sources:
            d.pop("registries", None)
    _serialize_sandbox(d)
    _serialize_substrate(cfg, d)
    _serialize_routing(d)
    return d


def _prune_unset(value: Any, *, drop_false: bool = False) -> Any:
    """Recursively drop ``None``, ``""``, empty lists/maps (Go ``omitempty``),
    plus ``False`` and ``0`` when ``drop_false`` (plain, non tri-state keys).
    Returns ``_V8_MISSING`` when nothing is left."""
    if isinstance(value, dict):
        out = {}
        for key, item in value.items():
            pruned = _prune_unset(item, drop_false=drop_false)
            if pruned is not _V8_MISSING:
                out[key] = pruned
            elif key == "first_party_allow_list" and item == []:
                # An explicit empty list disables Go's built-in exemptions.
                out[key] = []
        return out or _V8_MISSING
    if isinstance(value, list):
        items = [_prune_unset(item, drop_false=drop_false) for item in value]
        items = [item for item in items if item is not _V8_MISSING]
        return items or _V8_MISSING
    if value is None or value == "":
        return _V8_MISSING
    is_zero = isinstance(value, int | float) and not isinstance(value, bool) and value == 0
    if drop_false and (value is False or is_zero):
        return _V8_MISSING
    return value


def _prune_v9_block(parent: Any, key: str, *, drop_false: bool = False) -> None:
    """Replace ``parent[key]`` by its pruned form, or drop it when empty."""
    if not isinstance(parent, dict) or key not in parent:
        return
    pruned = _prune_unset(parent[key], drop_false=drop_false)
    if pruned is _V8_MISSING:
        parent.pop(key, None)
    else:
        parent[key] = pruned


def _serialize_v9_rules_scope(block: Any) -> None:
    """Drop an unset ``rule_pack`` / ``rules`` / ``cascade`` on a guardrail scope."""
    if not isinstance(block, dict):
        return
    if not block.get("rule_pack"):
        block.pop("rule_pack", None)
    _prune_v9_block(block, "rules")
    _prune_v9_block(block, "cascade")


def _serialize_v9_guardrail_keys(guardrail: Any) -> None:
    if not isinstance(guardrail, dict):
        return
    _serialize_v9_rules_scope(guardrail)
    _prune_v9_block(guardrail, "custom_packs")
    _prune_v9_block(guardrail, "code_ast")
    if not guardrail.get("cisco_trust_level"):
        guardrail.pop("cisco_trust_level", None)
    if not guardrail.get("internal_domains"):
        guardrail.pop("internal_domains", None)
    judge = guardrail.get("judge")
    if isinstance(judge, dict) and not judge.get("trace"):
        judge.pop("trace", None)


def _serialize_v9_scanner_keys(scanners: Any) -> None:
    if not isinstance(scanners, dict):
        return
    skill = scanners.get("skill_scanner")
    if isinstance(skill, dict):
        for key in ("judge_source", "fail_on_severity", "review_queue_min"):
            if not skill.get(key):
                skill.pop(key, None)
        for key in ("policy_file", "analyzers", "timeouts"):
            _prune_v9_block(skill, key, drop_false=True)
    mcp = scanners.get("mcp_scanner")
    if isinstance(mcp, dict):
        for key in ("judge_source", "unverified_server"):
            if not mcp.get(key):
                mcp.pop(key, None)
        _prune_v9_block(mcp, "virustotal", drop_false=True)
        _prune_v9_block(mcp, "yara")


def _strip_ai_discovery_omitempty(ai_discovery: Any) -> None:
    """Mirror Go's omission of default-valued optional discovery settings."""
    if not isinstance(ai_discovery, dict):
        return
    for key in ("include_user_principal", "include_skill_manifests"):
        if not ai_discovery.get(key):
            ai_discovery.pop(key, None)
    if ai_discovery.get("skill_scan") is None:
        ai_discovery.pop("skill_scan", None)
    if not ai_discovery.get("trusted_ad_child_domains"):
        ai_discovery.pop("trusted_ad_child_domains", None)
    if ai_discovery.get("ide_inventory") in (None, "", "all"):
        ai_discovery.pop("ide_inventory", None)


def _strip_empty_keys(block: dict[str, Any], keys: tuple[str, ...]) -> None:
    for key in keys:
        if block.get(key) in (None, ""):
            block.pop(key, None)


def _strip_unset_sandbox_keys(section: dict[str, Any]) -> None:
    """Drop the unset keys of a profile sandbox section, as Go's omitempty
    tags do: an unset tri-state (None), string, list or max_resources value
    and block_large_uploads false. An explicit tri-state false stays."""
    resources = section.get("max_resources")
    if isinstance(resources, dict):
        _strip_empty_keys(resources, ("cpu", "memory"))
        if not resources:
            section.pop("max_resources", None)
    for key in list(section):
        value = section[key]
        if value is None or value == "" or value == [] or (key == "block_large_uploads" and value is False):
            section.pop(key, None)


def _serialize_guardrail_profiles(cfg: Config, guardrail: Any) -> None:
    """Mirror Go's ``omitempty`` tags on the guardrail profile fields.

    Empty profiles, assignments and default profile are dropped so existing
    configs stay byte-identical, and unset profile fields are dropped so the
    serialized profile only spells what the operator set (the v8 schema
    rejects ``enabled`` and ``hook_fail_mode`` inside a profile, so an unset
    one must not be written as an empty value). Like ``guardrail.connectors``,
    a map that was populated at load and is now empty is written as ``{}`` so
    the v8 structural delta clears it on disk.
    """
    if not isinstance(guardrail, dict):
        return
    profiles = guardrail.get("profiles")
    if not profiles:
        if (getattr(cfg, "_loaded_authoritative_dicts", None) or {}).get("guardrail.profiles"):
            guardrail["profiles"] = {}
        else:
            guardrail.pop("profiles", None)
    elif isinstance(profiles, dict):
        for profile in profiles.values():
            if not isinstance(profile, dict):
                continue
            _strip_empty_keys(
                profile,
                ("description", "mode", "block_message", "hilt", "enabled", "hook_fail_mode", "sandbox", "routing",
                 "machine_overlay"),
            )
            if not profile.get("priority"):
                profile.pop("priority", None)
            if isinstance(profile.get("sandbox"), dict):
                _strip_unset_sandbox_keys(profile["sandbox"])
            _strip_unset_levels(profile)
            _serialize_v9_rules_scope(profile)
            connectors = profile.get("connectors")
            if not connectors:
                profile.pop("connectors", None)
                continue
            for entry in connectors.values():
                if isinstance(entry, dict):
                    _strip_empty_keys(
                        entry, ("mode", "hilt", "hook_fail_mode", "block_message", "enabled")
                    )
                    _strip_unset_levels(entry)
                    _serialize_v9_rules_scope(entry)
    assignments = guardrail.get("profile_assignments")
    if not assignments:
        guardrail.pop("profile_assignments", None)
    elif isinstance(assignments, list):
        for assignment in assignments:
            match = assignment.get("match") if isinstance(assignment, dict) else None
            if isinstance(match, dict):
                for key in ("groups", "users", "connectors", "agents"):
                    if not match.get(key):
                        match.pop(key, None)
                sub = match.get("substrate")
                if isinstance(sub, dict):
                    for key in ("atespaces", "templates", "workloads"):
                        if not sub.get(key):
                            sub.pop(key, None)
                if not match.get("substrate"):
                    match.pop("substrate", None)
    if not guardrail.get("default_profile"):
        guardrail.pop("default_profile", None)
    if not guardrail.get("profile_selection"):
        guardrail.pop("profile_selection", None)


def _strip_unset_levels(block: Any) -> None:
    """Drop an unset ``block_at`` / ``alert_at`` (Go ``yaml:",omitempty"``).

    Inheriting is spelled by leaving the key out, so configs that never set
    a level stay byte-identical after a load/save round-trip and clearing
    one removes it from disk through the v8 structural delta.
    """
    if not isinstance(block, dict):
        return
    for key in ("block_at", "alert_at"):
        if not block.get(key):
            block.pop(key, None)


def _serialize_routing(d: dict[str, Any]) -> None:
    """Compact the ``routing:`` block, omitting fields at their zero value.

    Mirrors Go's ``yaml:",omitempty"`` so configs that never opt in stay
    byte-identical after a load/save round-trip.
    """
    routing = d.get("routing")
    if not isinstance(routing, dict):
        return
    nested_fields = (
        "remote",
        "models",
        "signals",
        "decisions",
        *ROUTING_NESTED_1010_KEYS,
    )
    has_value = any(
        (
            routing.get("enabled"),
            routing.get("version"),
            routing.get("port"),
            routing.get("algorithm"),
            routing.get("classifier"),
            routing.get("min_confidence"),
            routing.get("on_classifier_error"),
            routing.get("default_alias"),
            routing.get("allow_user_override"),
            *(routing.get(name) for name in nested_fields),
        )
    )
    if not has_value:
        d.pop("routing", None)
        return
    if not routing.get("version"):
        routing.pop("version", None)
    if not routing.get("port"):
        routing.pop("port", None)
    if not routing.get("algorithm"):
        routing.pop("algorithm", None)
    for name in ("classifier", "min_confidence", "on_classifier_error", "default_alias", "allow_user_override"):
        if not routing.get(name):
            routing.pop(name, None)
    for name in nested_fields:
        if not routing.get(name):
            routing.pop(name, None)


def _load_existing_config_yaml(path: str) -> dict[str, Any]:
    """Best-effort read of an existing ``config.yaml`` (the managed check).

    Returns ``{}`` when the file is missing, unreadable, malformed or not a
    mapping, with a warning for the last three. A save never merges into
    this: it reads the file with :func:`_existing_document_for_save`.
    """
    try:
        raw = parse_config_yaml(read_config_text(path)) or {}
    except FileNotFoundError:
        return {}
    except OSError as exc:
        _log.warning("config: cannot read existing %s (%s)", path, exc)
        return {}
    except yaml.YAMLError as exc:
        _log.warning("config: existing %s failed to parse (%s)", path, exc)
        return {}
    if not isinstance(raw, dict):
        _log.warning("config: existing %s is not a YAML mapping (got %s)", path, type(raw).__name__)
        return {}
    from defenseclaw.observability.v8_config import drop_retired_scanner_keys

    # A save leaves out the scanner keys no scan read (GAP-0295, GAP-0301).
    drop_retired_scanner_keys(raw)
    return raw


def _existing_document_for_save(path: str, current: bytes) -> dict[str, Any]:
    """The on-disk document a save merges into; ``{}`` for an empty file.

    A file that does not parse, or is not a mapping, is refused as the CLI
    writer refuses it: a save used to fall back to a document of only the
    changed fields and replace the file with it, which dropped every other
    setting (listeners, connectors, pack pins) and the protection with them
    (GAP-0370). Nothing is written, and the error names the line.
    """
    from defenseclaw.config_writer import ConfigUnparseableError

    try:
        text = current.removeprefix(codecs.BOM_UTF8).decode("utf-8")
        raw = parse_config_yaml(text) if text.strip() else {}
    except UnicodeDecodeError as exc:
        raise ConfigUnparseableError(
            f"{path} is not UTF-8 text (byte {exc.start}); nothing was saved. "
            "Save it as UTF-8, then run 'defenseclaw config validate'"
        ) from exc
    except yaml.YAMLError as exc:
        from defenseclaw.observability.v8_config import yaml_error_mark

        mark = yaml_error_mark(exc)
        where = f"line {mark.line + 1}, column {mark.column + 1}: " if mark is not None else ""
        problem = str(getattr(exc, "problem", "") or "") or "malformed YAML"
        raise ConfigUnparseableError(
            f"{path} is not valid YAML ({where}{problem}); nothing was saved. "
            "Fix that line, then run 'defenseclaw config validate'"
        ) from exc
    if raw is None:
        return {}
    if not isinstance(raw, dict):
        raise ConfigUnparseableError(
            f"{path} is a YAML {type(raw).__name__}, not a mapping of settings; nothing was saved. "
            "Fix the file, then run 'defenseclaw config validate'"
        )
    return raw


# Dotted YAML paths whose VALUE is a dict[str, str]-style modeled
# collection — i.e. the dataclass is the SINGLE SOURCE OF TRUTH for
# the contents of the dict. When the caller clears one of these
# (sets it to ``{}``), the on-disk file MUST be cleared too;
# preserving the previous keys would leak stale secrets across rotations.
#
# The list is intentionally explicit (not auto-derived from
# dataclass introspection) because not every nested dataclass field
# typed as ``dict[str, str]`` is dataclass-authoritative — some
# carry user-supplied free-form keys we want to preserve. Any new
# secret-bearing modeled dict added to a config dataclass MUST be added
# here so a clear-on-save honours the operator's intent.
#
# Format: dotted YAML path from the top-level config dict.
_AUTHORITATIVE_MODELED_DICT_PATHS: frozenset[str] = frozenset(
    {
        # Per-connector guardrail overrides map. This is fully modeled by
        # the dataclass (``guardrail.connectors``) and is the single source
        # of truth for the configured connector set. Without atomic replace,
        # the non-authoritative merge rescues keys that exist only on disk —
        # so ``setup remove <connector>`` would delete the key in-memory,
        # save, and then have it resurrected from the prior file on reload
        # (the removal never persists). Marking it authoritative makes a
        # deleted/cleared connector propagate to disk, which is the whole
        # point of the removal.
        "guardrail.connectors",
        # Identity-based guardrail profiles map: fully modeled, so a removed
        # profile must not be resurrected from the prior file.
        "guardrail.profiles",
        # Per-connector asset_policy overrides map (OTHER-7). Same rationale as
        # guardrail.connectors: the dataclass is the single source of truth for
        # the configured per-connector set, so clearing an override in-memory and
        # saving must propagate to disk rather than being rescued by the
        # non-authoritative merge from the prior file.
        "asset_policy.connectors",
        # Per-connector automatic application-protection overrides map. Same
        # authoritative-merge rationale as guardrail.connectors: the dataclass is
        # the modeled source of truth, so cleared connector overrides must not be
        # resurrected from the prior file.
        "application_protection.connectors",
        # Per-connector observability overrides map (D5b). Same rationale: the
        # dataclass is the single source of truth for the configured per-connector
        # routing set, so clearing a connector's sinks/webhooks override in-memory
        # and saving must propagate to disk rather than being rescued by the
        # non-authoritative merge from the prior file.
        "observability.connectors",
        "acp.clients",
        "acp.agents",
        "acp.bindings",
        "acp.profiles",
    }
)

# Nested NON-dict keys the dataclass owns and may intentionally omit.
#
# ``_config_to_dict`` strips these when they hold their zero value
# (omitempty parity with the Go side, so configs that never opted in
# stay byte-identical across load/save). At the TOP level the merge
# already handles this ("dataclass owns the key and chose to omit it →
# drop"), but the nested merge preserves unknown keys by default — so
# without this list, clearing an opted-in value pops the key from the
# new dict and the merge resurrects the stale on-disk value forever
# (observed live: ``guardrail judge remove all`` reported success while
# ``hook_connectors: ['*']`` survived every save). These are list /
# scalar keys, so the dict-shaped
# ``_AUTHORITATIVE_MODELED_DICT_PATHS`` mechanism above cannot cover
# them.
#
# Format: dotted YAML path of the KEY (not the containing dict).
_OWNED_NESTED_KEYS: frozenset[str] = frozenset(
    {
        # Hook-lane judge gate: empty list = lane off, stripped on save.
        "guardrail.judge.hook_connectors",
        # Decision-model-alone gate: empty list = only in front of the judge.
        "decision_model.hook_connectors",
        # Hook-lane judge timeout: 0 = gateway default, stripped on save.
        "guardrail.judge.hook_timeout",
        # Task-scope check of the tool judge: empty = built-in default, stripped on save.
        "guardrail.judge.intent_scope",
        # Judge call bound: 0 = no limit, stripped on save.
        "guardrail.judge.max_parallel",
        # Identity-based guardrail profile selection: empty = no profiles.
        "guardrail.profile_assignments",
        "guardrail.default_profile",
        # AI discovery identity/IDE opt-ins: stripped at their defaults.
        "ai_discovery.include_user_principal",
        "ai_discovery.include_skill_manifests",
        "ai_discovery.trusted_ad_child_domains",
        "ai_discovery.ide_inventory",
    }
)

_V8_UNMODELED_OR_REMOVED_TOP_LEVEL = frozenset({"audit_db", "observability"})
_V8_MISSING = object()

# v4 LLM field -> the v5 slot that _migrate_llm_fields() copies it into.
_LEGACY_LLM_SLOT_PAIRS: tuple[tuple[tuple[str, ...], tuple[str, ...]], ...] = (
    (("guardrail", "judge", "model"), ("guardrail", "judge", "llm", "model")),
    (("guardrail", "judge", "api_key_env"), ("guardrail", "judge", "llm", "api_key_env")),
    (("guardrail", "judge", "api_base"), ("guardrail", "judge", "llm", "base_url")),
    (("guardrail", "model"), ("guardrail", "llm", "model")),
    (("guardrail", "api_key_env"), ("guardrail", "llm", "api_key_env")),
    (("guardrail", "api_base"), ("guardrail", "llm", "base_url")),
    (("default_llm_model",), ("llm", "model")),
    (("default_llm_api_key_env",), ("llm", "api_key_env")),
    (("inspect_llm", "model"), ("llm", "model")),
    (("inspect_llm", "api_key_env"), ("llm", "api_key_env")),
    (("inspect_llm", "api_key"), ("llm", "api_key")),
    (("inspect_llm", "provider"), ("llm", "provider")),
    (("inspect_llm", "base_url"), ("llm", "base_url")),
)


def _dig(data: Any, path: tuple[str, ...]) -> Any:
    for key in path:
        if not isinstance(data, dict):
            return None
        data = data.get(key)
    return data


def _baseline_keeping_migrated_llm_slots(current: dict[str, Any], baseline: dict[str, Any]) -> dict[str, Any]:
    """Make a cleared v4 LLM field persist the v5 copy load made of it (GAP-2176).

    Load copies v4 LLM values into the v5 slots before it takes the save
    baseline, so the v5 copy looks unchanged and the modeled delta would write
    only the cleared v4 field: the value would be lost on disk. Drop those v5
    slots from the baseline so the delta writes them as well.
    """
    adjusted: dict[str, Any] | None = None
    for legacy, unified in _LEGACY_LLM_SLOT_PAIRS:
        if _dig(baseline, legacy) and not _dig(current, legacy) and _dig(current, unified):
            if adjusted is None:
                adjusted = copy.deepcopy(baseline)
            parent = _dig(adjusted, unified[:-1])
            if isinstance(parent, dict):
                parent.pop(unified[-1], None)
    return baseline if adjusted is None else adjusted


def _merge_v8_modeled_changes(
    existing: dict[str, Any],
    current: dict[str, Any],
    baseline: dict[str, Any],
) -> dict[str, Any]:
    """Apply only Python-modeled values changed since an exact-v8 load.

    The legacy dataclass materializes hundreds of defaults, including fields
    removed from v8. Writing its full shape is therefore unsafe. A structural
    delta preserves the latest on-disk canonical graph and concurrent edits,
    while still allowing ordinary setup commands to update unrelated supported
    configuration fields.
    """

    merged = copy.deepcopy(existing)
    for key in sorted(set(current) | set(baseline)):
        if key in _V8_UNMODELED_OR_REMOVED_TOP_LEVEL or key.startswith("_"):
            continue
        _apply_v8_modeled_delta(
            merged,
            key,
            current.get(key, _V8_MISSING),
            baseline.get(key, _V8_MISSING),
        )

    # ``observability`` is chiefly owned by the canonical v8 graph, so the
    # legacy Python dataclass must never replace that top-level mapping.  The
    # one target-runtime child it still owns is the notification-only
    # per-connector webhook map. Apply that child structurally while preserving
    # buckets, routes, destinations, redaction profiles, local storage, and any
    # other Go-owned observability state already on disk.
    current_observability = current.get("observability")
    baseline_observability = baseline.get("observability")
    current_connectors = (
        current_observability.get("connectors", _V8_MISSING) if isinstance(current_observability, dict) else _V8_MISSING
    )
    baseline_connectors = (
        baseline_observability.get("connectors", _V8_MISSING)
        if isinstance(baseline_observability, dict)
        else _V8_MISSING
    )
    if current_connectors != baseline_connectors:
        observability = merged.get("observability")
        if not isinstance(observability, dict):
            observability = {}
        else:
            observability = copy.deepcopy(observability)
        _apply_v8_modeled_delta(
            observability,
            "connectors",
            current_connectors,
            baseline_connectors,
        )
        merged["observability"] = observability
    return merged


def _apply_v8_modeled_delta(
    target: dict[str, Any],
    key: str,
    current: Any,
    baseline: Any,
) -> None:
    if current == baseline:
        return
    if current is _V8_MISSING:
        target.pop(key, None)
        return
    if isinstance(current, dict) and baseline is _V8_MISSING and isinstance(target.get(key), dict):
        # The load left the mapping out (all defaults) and another writer has
        # since saved it: merge this change into it, do not replace it
        # (GAP-1293).
        baseline = {}
    if isinstance(current, dict) and isinstance(baseline, dict):
        child = target.get(key)
        if not isinstance(child, dict):
            child = {}
        else:
            child = copy.deepcopy(child)
        for nested in sorted(set(current) | set(baseline)):
            _apply_v8_modeled_delta(
                child,
                nested,
                current.get(nested, _V8_MISSING),
                baseline.get(nested, _V8_MISSING),
            )
        if child:
            target[key] = child
        else:
            target.pop(key, None)
        return
    target[key] = copy.deepcopy(current)


def _without_substrate(d: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in d.items() if k != "substrate"}


def _default_notifications_dict() -> dict[str, Any]:
    from dataclasses import asdict

    return asdict(NotificationsConfig())


def _default_asset_policy_dict() -> dict[str, Any]:
    from dataclasses import asdict

    return asdict(AssetPolicyConfig())


def _prune_asset_policy_rules(asset_policy: Any) -> None:
    """Drop the unset fields of every ``asset_policy.<type>`` rule (Go ``omitempty``).

    A blocked skill is a name and a reason; the empty connector, url, command,
    args_prefix, transport and source_path_contains of the dataclass are not
    written (GAP-0060).
    """
    if not isinstance(asset_policy, dict):
        return
    for type_key in ("mcp", "plugin", "skill"):
        block = asset_policy.get(type_key)
        if not isinstance(block, dict):
            continue
        for list_key in ("registry", "allowed", "denied"):
            rules = block.get(list_key)
            if isinstance(rules, list):
                block[list_key] = [
                    {key: value for key, value in rule.items() if value not in ("", None, [])}
                    if isinstance(rule, dict)
                    else rule
                    for rule in rules
                ]


def _baseline_with_default_asset_policy(baseline: dict[str, Any]) -> dict[str, Any]:
    """The save baseline, with the default ``asset_policy`` a load leaves out.

    A config with no ``asset_policy`` loads as the all-default block, which the
    serializer omits, so the load snapshot has no such key. Without it the first
    rule added (``skill block``) looked like a brand-new tree and the whole
    default block was written to config.yaml. Taking the defaults as the baseline
    writes only what changed (GAP-0060).
    """
    if "asset_policy" in baseline:
        return baseline
    return {**baseline, "asset_policy": default_asset_policy_baseline()}


def default_asset_policy_baseline() -> dict[str, Any]:
    """The all-default ``asset_policy`` in the form the serializer would write it."""
    default = _default_asset_policy_dict()
    if not default.get("connectors"):
        default.pop("connectors", None)
    _prune_v9_block(default, "tool")
    _prune_asset_policy_rules(default)
    return default


def _serialize_asset_policy_connectors(cfg: Config, asset_policy: Any) -> None:
    """In-place YAML cleanup for ``asset_policy.connectors`` (OTHER-7).

    Mirrors Go's ``yaml:",omitempty"`` tags and the ``guardrail.connectors``
    serialization handling:

    * Empty map + never loaded with connectors → drop the key so a
      global-only config stays byte-identical after a load/save round-trip.
    * Empty map + WAS loaded with connectors → emit an explicit
      ``connectors: {}`` so the v8 structural delta clears the on-disk block.
    * Non-empty map → drop ``None`` per-type blocks, an unset (``None``)
      ``registry_required``, and empty-string scalars so a populated map
      round-trips without ``mcp: null`` / ``registry_required: null`` noise.

    This runs only on a non-default ``asset_policy`` block (the all-default
    strip already removed the default case, which still carries the
    ``connectors: {}`` key needed for that equality check).
    """
    if not isinstance(asset_policy, dict):
        return
    connectors = asset_policy.get("connectors")
    if not connectors:
        had_connectors = bool((getattr(cfg, "_loaded_authoritative_dicts", None) or {}).get("asset_policy.connectors"))
        if had_connectors:
            asset_policy["connectors"] = {}
        else:
            asset_policy.pop("connectors", None)
        return
    if not isinstance(connectors, dict):
        asset_policy.pop("connectors", None)
        return
    for entry in connectors.values():
        if not isinstance(entry, dict):
            continue
        if not entry.get("mode"):
            entry.pop("mode", None)
        for ttype in ("mcp", "skill", "plugin"):
            block = entry.get(ttype)
            if block is None:
                entry.pop(ttype, None)
                continue
            if isinstance(block, dict):
                if not block.get("default"):
                    block.pop("default", None)
                if block.get("registry_required") is None:
                    block.pop("registry_required", None)
                if not block.get("registry_empty_action"):
                    block.pop("registry_empty_action", None)


def _strip_webhook_omitempty(wh: Any) -> None:
    """Drop zero-valued optional webhook keys in place.

    Mirrors Go's ``omitempty`` behavior for ``cooldown_seconds``, ``name``, and
    ``secret_env`` so a webhook that never set those fields remains valid under
    the strict v8 environment-variable grammar. Shared by the top-level
    ``webhooks:`` serialization and the notification-only per-connector map.
    """
    if not isinstance(wh, dict):
        return
    # Tri-state cooldown_seconds: None means "use the Go dispatcher default";
    # drop the key so the YAML stays minimal. An explicit 0 / positive int is
    # kept verbatim.
    if wh.get("cooldown_seconds", None) is None:
        wh.pop("cooldown_seconds", None)
    if wh.get("name", "") == "":
        wh.pop("name", None)
    if wh.get("secret_env", "") == "":
        wh.pop("secret_env", None)


def _serialize_observability(cfg: Config, observability: Any, d: dict[str, Any]) -> None:
    """Serialize the Python-owned notification subset of ``observability``.

    Mirrors the ``asset_policy.connectors`` serialization handling:

    * Empty/absent connectors + never loaded with connectors → drop the
      whole ``observability:`` key so a global-only config stays
      byte-identical after a load/save round-trip.
    * Empty connectors + WAS loaded with connectors → emit an explicit
      ``observability: {connectors: {}}`` so the v8 structural delta clears the
      on-disk block.
    * Non-empty connectors → strip webhook zero values. Connector destinations
      belong in canonical v8 destinations/routes; this surface owns
      notifications only.
    """
    if not isinstance(observability, dict):
        d.pop("observability", None)
        return
    connectors = observability.get("connectors")
    if not connectors:
        had_connectors = bool((getattr(cfg, "_loaded_authoritative_dicts", None) or {}).get("observability.connectors"))
        if had_connectors:
            d["observability"] = {"connectors": {}}
        else:
            d.pop("observability", None)
        return
    if not isinstance(connectors, dict):
        d.pop("observability", None)
        return
    empty_connectors: list[str] = []
    for name, entry in connectors.items():
        if not isinstance(entry, dict):
            empty_connectors.append(name)
            continue
        webhooks = entry.get("webhooks")
        if webhooks is None:
            entry.pop("webhooks", None)
        elif isinstance(webhooks, list):
            for wh in webhooks:
                _strip_webhook_omitempty(wh)
        if not entry:
            empty_connectors.append(name)
    for name in empty_connectors:
        connectors.pop(name, None)
    if not connectors:
        d.pop("observability", None)


def _prune_ai_runtime_fields(ai_discovery: Any) -> None:
    """Drop the fields Go omits, without deciding whether the block survives."""
    if not isinstance(ai_discovery, dict):
        return
    runtime = ai_discovery.get("runtime")
    if not isinstance(runtime, dict):
        return
    for field_name in (
        "poll_interval_s", "min_risk_to_report", "chain_window_min", "enable_file_drop_detection"
    ):
        if not runtime.get(field_name):
            runtime.pop(field_name, None)
    for field_name in ("planes", "sanctioned_endpoints", "file_drop_roots"):
        if not runtime.get(field_name):
            runtime.pop(field_name, None)
    if runtime.get("correlate") is None:
        runtime.pop("correlate", None)


def _prune_ai_runtime(ai_discovery: Any) -> None:
    """Mirror Go's ``omitempty`` on the runtime block.

    The Go struct omits an unset interval, floor, or window so the effective
    default applies; the Python dataclass represents "unset" as 0, which the
    v8 schema rejects because 0 is outside every one of those ranges. Dropping
    the zeros keeps the two sides byte-identical and keeps a config that never
    touched the runtime planes from failing validation on save.

    ``correlate`` is dropped only when None. An explicit false must survive:
    it is the difference between "do not consult the inventory" and "the
    inventory disagreed".
    """
    _prune_ai_runtime_fields(ai_discovery)
    if not isinstance(ai_discovery, dict):
        return
    runtime = ai_discovery.get("runtime")
    if not isinstance(runtime, dict):
        return
    # A runtime block that says nothing beyond "off" is the default state and
    # does not belong on disk at all.
    #
    # The sentinel is derived from a pruned default rather than written out,
    # for the same reason the pruning above is shared: a literal is a drift
    # point. Add one more field defaulting to False or 0 and a hardcoded dict
    # stops matching, so a config that never touched the runtime planes starts
    # persisting a redundant runtime block.
    if runtime == _pruned_default_ai_runtime():
        ai_discovery.pop("runtime", None)


def _pruned_default_ai_runtime() -> dict[str, Any]:
    """The serialized shape of a runtime block an operator never configured."""
    from dataclasses import asdict

    reference: dict[str, Any] = {"runtime": asdict(AIRuntimeConfig())}
    # Prune everything except the emptiness check itself, which is what this
    # result feeds.
    _prune_ai_runtime_fields(reference)
    return reference.get("runtime", {})


def _disabled_ai_discovery_dict() -> dict[str, Any]:
    from dataclasses import asdict

    disabled = asdict(AIDiscoveryConfig(enabled=False))
    # Prune the reference the same way the serialized block is pruned, so the
    # "is this just the default?" comparison stays an equality check on one
    # shape rather than drifting every time a nested block gains a field.
    _prune_ai_runtime(disabled)
    _strip_ai_discovery_omitempty(disabled)
    return disabled


def _default_application_protection_dict() -> dict[str, Any]:
    from dataclasses import asdict

    return asdict(ApplicationProtectionConfig())


def _default_emergency_stop_dict() -> dict[str, Any]:
    from dataclasses import asdict

    return asdict(EmergencyStopConfig())


def _serialize_application_protection(cfg: Config, block: Any) -> None:
    if not isinstance(block, dict):
        return
    guard = block.get("guardrail")
    if isinstance(guard, dict):
        if guard.get("enabled") is None:
            guard.pop("enabled", None)
        if guard.get("hilt") is None:
            guard.pop("hilt", None)
        _strip_unset_levels(guard)
        if guard == {"mode": "observe"}:
            block.pop("guardrail", None)
        elif not any(guard.values()):
            block.pop("guardrail", None)
    asset = block.get("asset_policy")
    if isinstance(asset, dict):
        if asset == {"mode": "observe"}:
            block.pop("asset_policy", None)
        elif not any(asset.values()):
            block.pop("asset_policy", None)
    conns = block.get("connectors")
    if not conns:
        had_connectors = bool(
            (getattr(cfg, "_loaded_authoritative_dicts", None) or {}).get("application_protection.connectors")
        )
        if had_connectors:
            block["connectors"] = {}
        else:
            block.pop("connectors", None)
        return
    if isinstance(conns, dict):
        for entry in conns.values():
            if not isinstance(entry, dict):
                continue
            if entry.get("enabled") is None:
                entry.pop("enabled", None)
            if entry.get("min_confidence") is None:
                entry.pop("min_confidence", None)
            guard = entry.get("guardrail")
            if isinstance(guard, dict):
                if guard.get("enabled") is None:
                    guard.pop("enabled", None)
                if guard.get("hilt") is None:
                    guard.pop("hilt", None)
                _strip_unset_levels(guard)
                if not any(guard.values()):
                    entry.pop("guardrail", None)
            asset = entry.get("asset_policy")
            if isinstance(asset, dict) and not any(asset.values()):
                entry.pop("asset_policy", None)


def _merge_inspect_llm(raw: dict[str, Any] | None) -> InspectLLMConfig:
    if not raw:
        return InspectLLMConfig()
    return InspectLLMConfig(
        provider=raw.get("provider", ""),
        model=raw.get("model", ""),
        api_key=raw.get("api_key", ""),
        api_key_env=raw.get("api_key_env", ""),
        base_url=raw.get("base_url", ""),
        timeout=raw.get("timeout", 30),
        max_retries=raw.get("max_retries", 3),
    )


def _merge_bedrock(raw: Any) -> BedrockKeyConfig | None:
    if not isinstance(raw, dict):
        return None
    aliases_raw = raw.get("deployment_aliases", {})
    aliases: dict[str, str] = {}
    if isinstance(aliases_raw, dict):
        for k, v in aliases_raw.items():
            if k and v:
                aliases[str(k)] = str(v)
    return BedrockKeyConfig(
        region=str(raw.get("region", "") or ""),
        auth_mode=str(raw.get("auth_mode", "api_key") or "api_key").strip().lower(),
        access_key_env=str(raw.get("access_key_env", "") or ""),
        secret_key_env=str(raw.get("secret_key_env", "") or ""),
        session_token_env=str(raw.get("session_token_env", "") or ""),
        profile_name=str(raw.get("profile_name", "") or ""),
        inference_profile=str(raw.get("inference_profile", "") or ""),
        deployment_aliases=aliases,
    )


def _merge_vertex(raw: Any) -> VertexKeyConfig | None:
    if not isinstance(raw, dict):
        return None
    return VertexKeyConfig(
        project_id=str(raw.get("project_id", "") or ""),
        region=str(raw.get("region", "") or ""),
        auth_mode=str(raw.get("auth_mode", "service_account") or "service_account"),
        service_account_json_env=str(
            raw.get("service_account_json_env", "GOOGLE_APPLICATION_CREDENTIALS") or "GOOGLE_APPLICATION_CREDENTIALS"
        ),
    )


def _merge_azure(raw: Any) -> AzureKeyConfig | None:
    if not isinstance(raw, dict):
        return None
    aliases_raw = raw.get("deployment_aliases", {})
    aliases: dict[str, str] = {}
    if isinstance(aliases_raw, dict):
        for k, v in aliases_raw.items():
            if k and v:
                aliases[str(k)] = str(v)
    return AzureKeyConfig(
        endpoint=str(raw.get("endpoint", "") or ""),
        api_version=str(raw.get("api_version", "2024-10-21") or "2024-10-21"),
        auth_mode=str(raw.get("auth_mode", "api_key") or "api_key"),
        deployment_aliases=aliases,
    )


def _merge_tls(raw: Any) -> LLMTLSConfig | None:
    if not isinstance(raw, dict):
        return None
    ca_cert_pem = str(raw.get("ca_cert_pem", "") or "")
    insecure_skip_verify = _coerce_bool(raw.get("insecure_skip_verify", False))
    # CA pinning and skip-verify are mutually exclusive; prefer the CA when
    # both appear in persisted config (F-0141).
    if ca_cert_pem.strip():
        insecure_skip_verify = False
    return LLMTLSConfig(
        ca_cert_pem=ca_cert_pem,
        insecure_skip_verify=insecure_skip_verify,
    )


def _merge_llm(raw: dict[str, Any] | None) -> LLMConfig:
    """Parse a unified llm: block. Mirrors Go's mapstructure decode.

    Empty / missing blocks return a zero-value LLMConfig; per-component
    overrides inherit from the top level via Config.resolve_llm.
    """
    if not raw:
        return LLMConfig()
    return LLMConfig(
        model=str(raw.get("model", "") or ""),
        provider=str(raw.get("provider", "") or ""),
        api_key=str(raw.get("api_key", "") or ""),
        api_key_env=str(raw.get("api_key_env", "") or ""),
        base_url=str(raw.get("base_url", "") or ""),
        timeout=int(raw.get("timeout", 0) or 0),
        max_retries=int(raw.get("max_retries", 0) or 0),
        region=str(raw.get("region", "") or ""),
        instance_name=str(raw.get("instance_name", "") or ""),
        bedrock=_merge_bedrock(raw.get("bedrock")),
        vertex=_merge_vertex(raw.get("vertex")),
        azure=_merge_azure(raw.get("azure")),
        tls=_merge_tls(raw.get("tls")),
    )


def _migrate_llm_fields(cfg: Config) -> None:
    """v4→v5 migration: copy legacy LLM fields into the unified
    :class:`LLMConfig` slots so :meth:`Config.resolve_llm` returns the
    same answers as the pre-v5 functions.

    Idempotent: already-populated v5 slots are left untouched. The
    legacy fields are NOT cleared in-place — ``defenseclaw setup
    migrate-llm`` is the tool that rewrites the on-disk YAML.

    Emits a one-shot deprecation warning (via the standard ``logging``
    module, which is wired up to stderr + audit pipeline in
    cli/defenseclaw/__init__.py) when legacy LLM fields are detected
    so operators notice the drift before v6 removes the fallbacks.
    The warning is emitted at most once per process for the same legacy
    field set so command-level config reloads don't spam.
    """
    legacy_fields: list[str] = []
    if cfg.inspect_llm.model or cfg.inspect_llm.provider or cfg.inspect_llm.api_key_env:
        legacy_fields.append("inspect_llm")
    if cfg.default_llm_model:
        legacy_fields.append("default_llm_model")
    if cfg.default_llm_api_key_env:
        legacy_fields.append("default_llm_api_key_env")
    if cfg.guardrail.model or cfg.guardrail.api_key_env or cfg.guardrail.api_base:
        legacy_fields.append("guardrail.{model,api_key_env,api_base}")
    if cfg.guardrail.judge.model or cfg.guardrail.judge.api_key_env or cfg.guardrail.judge.api_base:
        legacy_fields.append("guardrail.judge.{model,api_key_env,api_base}")

    legacy_key = tuple(legacy_fields)
    if legacy_key and legacy_key not in _llm_migration_warned_keys:
        _log.warning(
            "config: deprecated v4 LLM fields detected (%s); values are still honored "
            "but will be removed in a future release. Run `defenseclaw setup migrate-llm` "
            "to rewrite config.yaml to the unified llm: block.",
            ", ".join(legacy_fields),
        )
        _llm_migration_warned_keys.add(legacy_key)
    # Top-level.
    if not cfg.llm.api_key_env:
        if cfg.default_llm_api_key_env:
            cfg.llm.api_key_env = cfg.default_llm_api_key_env
        elif cfg.inspect_llm.api_key_env:
            cfg.llm.api_key_env = cfg.inspect_llm.api_key_env
    if not cfg.llm.api_key and cfg.inspect_llm.api_key:
        cfg.llm.api_key = cfg.inspect_llm.api_key
    if not cfg.llm.model:
        if cfg.default_llm_model:
            cfg.llm.model = cfg.default_llm_model
        elif cfg.inspect_llm.model:
            cfg.llm.model = cfg.inspect_llm.model
    if not cfg.llm.provider and cfg.inspect_llm.provider:
        cfg.llm.provider = cfg.inspect_llm.provider
    if not cfg.llm.base_url and cfg.inspect_llm.base_url:
        cfg.llm.base_url = cfg.inspect_llm.base_url
    if cfg.llm.timeout == 0 and cfg.inspect_llm.timeout > 0:
        cfg.llm.timeout = cfg.inspect_llm.timeout
    if cfg.llm.max_retries == 0 and cfg.inspect_llm.max_retries > 0:
        cfg.llm.max_retries = cfg.inspect_llm.max_retries

    # Guardrail upstream.
    if not cfg.guardrail.llm.model and cfg.guardrail.model:
        cfg.guardrail.llm.model = cfg.guardrail.model
    if not cfg.guardrail.llm.api_key_env and cfg.guardrail.api_key_env:
        cfg.guardrail.llm.api_key_env = cfg.guardrail.api_key_env
    if not cfg.guardrail.llm.base_url and cfg.guardrail.api_base:
        cfg.guardrail.llm.base_url = cfg.guardrail.api_base

    # Judge.
    if not cfg.guardrail.judge.llm.model and cfg.guardrail.judge.model:
        cfg.guardrail.judge.llm.model = cfg.guardrail.judge.model
    if not cfg.guardrail.judge.llm.api_key_env and cfg.guardrail.judge.api_key_env:
        cfg.guardrail.judge.llm.api_key_env = cfg.guardrail.judge.api_key_env
    if not cfg.guardrail.judge.llm.base_url and cfg.guardrail.judge.api_base:
        cfg.guardrail.judge.llm.base_url = cfg.guardrail.judge.api_base

    # v5→v6: auto-derive `llm.instance_name` from a legacy `base_url`
    # that matches a custom-providers.json overlay entry. Keeps the
    # overlay as the single source of truth for self-hosted endpoints
    # (so rotating the TLS bundle or base URL in one place is enough).
    _derive_instance_name_from_base_url(cfg)


def _derive_instance_name_from_base_url(cfg: Config) -> None:
    """Set ``llm.instance_name`` for any LLMConfig whose ``base_url``
    matches an entry in ``~/.defenseclaw/custom-providers.json``.

    Idempotent: a config that already pins ``instance_name`` is left
    untouched. The legacy ``base_url`` is cleared on the migrated
    block(s) so the overlay's value (with its TLS settings) is the
    only thing the gateway resolves at runtime.
    """
    from defenseclaw import derived_providers

    try:
        providers = derived_providers.configured_providers(cfg)
    except Exception:  # noqa: BLE001 - loading must not fail on the overlay
        return
    by_url: dict[str, str] = {}
    for p in providers:
        if not isinstance(p, dict):
            continue
        name = str(p.get("name") or "").strip()
        url = str(p.get("base_url") or "").strip()
        if name and url:
            by_url[url.rstrip("/")] = name

    if not by_url:
        return

    def _maybe_apply(llm: LLMConfig) -> None:
        if (llm.instance_name or "").strip():
            return
        url = (llm.base_url or "").strip().rstrip("/")
        if not url:
            return
        match = by_url.get(url)
        if match:
            llm.instance_name = match
            llm.base_url = ""

    _maybe_apply(cfg.llm)
    _maybe_apply(cfg.guardrail.llm)
    _maybe_apply(cfg.guardrail.judge.llm)
    _maybe_apply(cfg.scanners.skill_scanner.llm)
    _maybe_apply(cfg.scanners.mcp_scanner.llm)
    _maybe_apply(cfg.scanners.plugin_llm)


def _merge_asset_policy(raw: dict[str, Any] | None) -> AssetPolicyConfig:
    if not isinstance(raw, dict):
        return AssetPolicyConfig()
    return AssetPolicyConfig(
        enabled=bool(raw.get("enabled", False)),
        mode=str(raw.get("mode", "observe") or "observe"),
        mcp=_merge_asset_type_policy(raw.get("mcp"), runtime=True),
        skill=_merge_asset_type_policy(raw.get("skill"), runtime=False),
        plugin=_merge_asset_type_policy(raw.get("plugin"), runtime=False),
        tool=_merge_asset_tool_policy(raw.get("tool")),
        connectors=_merge_asset_policy_connectors(raw.get("connectors")),
    )


def _merge_asset_policy_connectors(
    raw: Any,
) -> dict[str, PerConnectorAssetPolicy]:
    """Parse the optional ``asset_policy.connectors`` map (OTHER-7).

    Mirrors the Go unmarshal of ``map[string]PerConnectorAssetPolicy`` and
    :func:`_merge_guardrail_connectors`. A non-mapping or empty value yields
    an empty dict (legacy global-only behavior). Per-type blocks are parsed
    only when present so ``None`` means "inherit the global per-type policy".
    """
    if not isinstance(raw, dict) or not raw:
        return {}
    out: dict[str, PerConnectorAssetPolicy] = {}
    for name, entry in raw.items():
        entry = entry if isinstance(entry, dict) else {}
        out[str(name)] = PerConnectorAssetPolicy(
            mode=str(entry.get("mode", "") or ""),
            mcp=_merge_per_connector_asset_type_policy(entry.get("mcp")),
            skill=_merge_per_connector_asset_type_policy(entry.get("skill")),
            plugin=_merge_per_connector_asset_type_policy(entry.get("plugin")),
        )
    return out


def _merge_per_connector_asset_type_policy(
    raw: Any,
) -> PerConnectorAssetTypePolicy | None:
    """Parse one per-connector per-type scalar block.

    Returns ``None`` for an absent / non-mapping / empty block so the
    resolver inherits the global per-type policy entirely.
    ``registry_required`` is parsed only when an explicit bool is present
    (mirrors the Go ``*bool`` inherit-on-nil); any non-bool value (including
    ``null``) is treated as unset.
    """
    if not isinstance(raw, dict) or not raw:
        return None
    rr = raw.get("registry_required")
    return PerConnectorAssetTypePolicy(
        default=str(raw.get("default", "") or ""),
        registry_required=rr if isinstance(rr, bool) else None,
        registry_empty_action=str(raw.get("registry_empty_action", "") or ""),
    )


def _merge_asset_type_policy(raw: dict[str, Any] | None, *, runtime: bool) -> AssetTypePolicy:
    if not isinstance(raw, dict):
        base = AssetTypePolicy()
    else:
        base = AssetTypePolicy(
            default=str(raw.get("default", "allow") or "allow"),
            registry_required=bool(raw.get("registry_required", False)),
            registry=_merge_asset_rules(raw.get("registry")),
            allowed=_merge_asset_rules(raw.get("allowed")),
            denied=_merge_asset_rules(raw.get("denied")),
            runtime_detection=_merge_asset_runtime_detection(raw.get("runtime_detection")),
            registry_empty_action=str(
                raw.get("registry_empty_action", "deny") or "deny",
            )
            .strip()
            .lower(),
        )
    if not runtime:
        base.runtime_detection = AssetRuntimeDetectionConfig(
            enabled=False,
            terminal_commands=False,
            unknown_terminal_mcp="observe",
        )
    return base


def _merge_asset_runtime_detection(raw: dict[str, Any] | None) -> AssetRuntimeDetectionConfig:
    if not isinstance(raw, dict):
        return AssetRuntimeDetectionConfig()
    return AssetRuntimeDetectionConfig(
        enabled=bool(raw.get("enabled", False)),
        terminal_commands=bool(raw.get("terminal_commands", True)),
        unknown_terminal_mcp=str(raw.get("unknown_terminal_mcp", "observe") or "observe"),
    )


def _merge_registries(raw: Any) -> RegistriesConfig:
    """Build a :class:`RegistriesConfig` from the YAML ``registries:`` block.

    Unknown ``kind`` / ``content`` values are coerced to safe defaults
    (``http_yaml`` / ``skill``) rather than raising — the loader has to
    survive on best-effort because corrupted config files are recoverable
    only if every other section still loads. The CLI's ``registry add``
    flow validates strictly so user-driven entries always land in the
    canonical shape.

    Coercions are logged at WARNING via :mod:`logging` (also written
    to stderr at startup) so a typo in ``kind:`` doesn't sit hidden
    inside the loader; without the warning operators previously hit
    cryptic "no entries returned" failures during sync because the
    coerced ``http_yaml`` adapter would fetch the wrong URL shape.

    Sources with an empty ``id`` are silently skipped — they cannot be
    addressed by ``registry sync <id>`` anyway and would only confuse
    downstream code.
    """
    if not isinstance(raw, dict):
        return RegistriesConfig()
    raw_sources = raw.get("sources")
    if not isinstance(raw_sources, list):
        return RegistriesConfig()
    sources: list[RegistrySource] = []
    seen_ids: set[str] = set()
    for entry in raw_sources:
        if not isinstance(entry, dict):
            continue
        sid = str(entry.get("id", "") or "").strip()
        if not sid or sid in seen_ids:
            continue
        seen_ids.add(sid)
        raw_kind = str(entry.get("kind", "http_yaml") or "http_yaml").strip()
        kind = raw_kind.lower()
        if kind not in REGISTRY_KINDS:
            _log.warning(
                "registries.sources[id=%r]: unknown kind %r; coercing to 'http_yaml'. Valid kinds: %s",
                sid,
                raw_kind,
                ", ".join(REGISTRY_KINDS),
            )
            kind = "http_yaml"
        raw_content = str(entry.get("content", "skill") or "skill").strip()
        content = raw_content.lower()
        if content not in REGISTRY_CONTENT_TYPES:
            _log.warning(
                "registries.sources[id=%r]: unknown content %r; coercing to 'skill'. Valid content types: %s",
                sid,
                raw_content,
                ", ".join(REGISTRY_CONTENT_TYPES),
            )
            content = "skill"
        sources.append(
            RegistrySource(
                id=sid,
                kind=kind,
                url=str(entry.get("url", "") or ""),
                content=content,
                auth_env=str(entry.get("auth_env", "") or ""),
                enabled=bool(entry.get("enabled", True)),
                last_sync=str(entry.get("last_sync", "") or ""),
                last_status=str(entry.get("last_status", "") or ""),
            )
        )
    return RegistriesConfig(sources=sources)


def _merge_asset_rules(raw: Any) -> list[AssetPolicyRule]:
    if not isinstance(raw, list):
        return []
    rules: list[AssetPolicyRule] = []
    for entry in raw:
        if not isinstance(entry, dict):
            continue
        args_prefix = entry.get("args_prefix", [])
        if not isinstance(args_prefix, list):
            args_prefix = []
        source_path_contains = entry.get("source_path_contains", [])
        if not isinstance(source_path_contains, list):
            source_path_contains = []
        rules.append(
            AssetPolicyRule(
                name=str(entry.get("name", "") or ""),
                connector=str(entry.get("connector", "") or ""),
                reason=str(entry.get("reason", "") or ""),
                url=str(entry.get("url", "") or ""),
                command=str(entry.get("command", "") or ""),
                args_prefix=[str(v) for v in args_prefix],
                transport=str(entry.get("transport", "") or ""),
                source_path_contains=[str(v) for v in source_path_contains],
            )
        )
    return rules


def _merge_cisco_ai_defense(raw: dict[str, Any] | None) -> CiscoAIDefenseConfig:
    if not raw:
        return CiscoAIDefenseConfig()
    return CiscoAIDefenseConfig(
        config_poll_interval_seconds=raw.get("config_poll_interval_seconds"),
        endpoint=raw.get("endpoint", "https://us.api.inspect.aidefense.security.cisco.com"),
        api_key=raw.get("api_key", ""),
        api_key_env=raw.get("api_key_env", ""),
        timeout_ms=raw.get("timeout_ms", 3000),
        enabled_rules=raw.get("enabled_rules", []),
    )


def _judge_max_parallel(value: Any) -> int:
    """guardrail.judge.max_parallel as an int (0 = no limit), as Go reads it."""
    if isinstance(value, bool):
        return 0
    try:
        return max(int(value), 0)
    except (TypeError, ValueError):
        return 0


def _merge_judge(raw: dict[str, Any] | None) -> JudgeConfig:
    if not raw:
        return JudgeConfig()
    return JudgeConfig(
        enabled=raw.get("enabled", False),
        injection=raw.get("injection", True),
        pii=raw.get("pii", True),
        pii_prompt=raw.get("pii_prompt", True),
        pii_completion=raw.get("pii_completion", True),
        tool_injection=raw.get("tool_injection", True),
        exfil=raw.get("exfil", True),
        timeout=raw.get("timeout", 30.0),
        hook_connectors=raw.get("hook_connectors", []),
        hook_timeout=raw.get("hook_timeout", 0.0),
        intent_scope=raw.get("intent_scope", "") or "",
        max_parallel=_judge_max_parallel(raw.get("max_parallel", 0)),
        extra_body=raw.get("extra_body", {}),
        _max_parallel_explicit_zero=type(raw.get("max_parallel")) is int and raw["max_parallel"] == 0,
        trace=raw.get("trace", False) is True,
        llm=_merge_llm(raw.get("llm")),
        model=raw.get("model", ""),
        api_key_env=raw.get("api_key_env", ""),
        api_base=raw.get("api_base", ""),
        fallbacks=raw.get("fallbacks", []),
        adjudication_timeout=raw.get("adjudication_timeout", 5.0),
    )


def _merge_guardrail(raw: dict[str, Any] | None, data_dir: str) -> GuardrailConfig:
    if not raw:
        return GuardrailConfig()
    hilt_raw = raw.get("hilt")
    private_upstreams_raw = raw.get("allow_private_upstreams", [])
    private_upstreams = (
        [str(value).strip() for value in private_upstreams_raw if str(value).strip()]
        if isinstance(private_upstreams_raw, list | tuple)
        else []
    )
    merged = GuardrailConfig(
        enabled=raw.get("enabled", False),
        mode=raw.get("mode", "observe"),
        scanner_mode=raw.get("scanner_mode", "both"),
        host=raw.get("host", "localhost"),
        port=raw.get("port", 4000),
        llm=_merge_llm(raw.get("llm")),
        model=raw.get("model", ""),
        model_name=raw.get("model_name", ""),
        api_key_env=raw.get("api_key_env", ""),
        api_base=raw.get("api_base", ""),
        allow_private_upstreams=private_upstreams,
        original_model=raw.get("original_model", ""),
        block_message=raw.get("block_message", ""),
        judge=_merge_judge(raw.get("judge")),
        detection_strategy=raw.get("detection_strategy", "regex_judge"),
        detection_strategy_prompt=raw.get("detection_strategy_prompt", ""),
        detection_strategy_completion=raw.get("detection_strategy_completion", ""),
        detection_strategy_tool_result=raw.get("detection_strategy_tool_result", ""),
        detection_strategy_tool_call=raw.get("detection_strategy_tool_call", ""),
        semantic_tool_result_threshold=raw.get("semantic_tool_result_threshold"),
        effects_rules_tier=raw.get("effects_rules_tier", "restricted"),
        secret_flow=_merge_secret_flow(raw.get("secret_flow")),
        code_ast=_merge_code_ast(raw.get("code_ast")),
        judge_sweep=raw.get("judge_sweep", True),
        rule_pack=str(raw.get("rule_pack", "") or ""),
        custom_packs=_merge_custom_rule_packs(raw.get("custom_packs")),
        rules=_merge_guardrail_rules(raw.get("rules")) or GuardrailRulesConfig(),
        cisco_trust_level=str(raw.get("cisco_trust_level", "") or ""),
        internal_domains=_string_list(raw.get("internal_domains")),
        cascade=_merge_cascade(raw.get("cascade")),
        block_at=normalize_guardrail_level(raw.get("block_at")),
        alert_at=normalize_guardrail_level(raw.get("alert_at")),
        connector=raw.get("connector", ""),
        hilt=_merge_hilt(hilt_raw),
        hook_fail_mode=_normalize_hook_fail_mode(raw.get("hook_fail_mode", "")),
        llm_role=_normalize_llm_role(raw.get("llm_role", "")),
        connectors=_merge_guardrail_connectors(raw.get("connectors")),
        profiles=_merge_guardrail_profiles(raw.get("profiles")),
        profile_assignments=_merge_guardrail_profile_assignments(raw.get("profile_assignments")),
        default_profile=str(raw.get("default_profile", "") or "").strip(),
        profile_selection=str(raw.get("profile_selection", "") or "").strip(),
    )
    # The historical raw default is "closed"; keep presence for the OSS
    # outage resolver without changing that public config value.
    merged._hook_fail_mode_saved = bool(str(raw.get("hook_fail_mode", "") or "").strip())
    return merged


def _merge_guardrail_connectors(
    raw: Any, *, profile: bool = False,
) -> dict[str, PerConnectorGuardrailConfig]:
    """Parse the optional ``guardrail.connectors`` map.

    Mirrors the Go unmarshal of
    ``map[string]PerConnectorGuardrailConfig``. A non-mapping or empty
    value yields an empty dict (legacy single-connector behavior). The
    per-connector ``hilt`` block is parsed only when present so ``None``
    correctly means "inherit the global HILT".
    """
    if not isinstance(raw, dict) or not raw:
        return {}
    out: dict[str, PerConnectorGuardrailConfig] = {}
    for name, entry in raw.items():
        entry = entry if isinstance(entry, dict) else {}
        hilt_entry = entry.get("hilt")
        # ``enabled`` is parsed only when present so an absent key stays
        # ``None`` ("inherit default") rather than collapsing to a concrete
        # bool. A non-bool value is ignored (treated as unset) to match Go's
        # *bool nil semantics.
        enabled_raw = entry.get("enabled")
        enabled = enabled_raw if isinstance(enabled_raw, bool) else None
        out[str(name)] = PerConnectorGuardrailConfig(
            mode=entry.get("mode", ""),
            hilt=_merge_hilt(hilt_entry) if hilt_entry is not None and (not profile or bool(hilt_entry)) else None,
            hook_fail_mode=entry.get("hook_fail_mode", ""),
            block_message=entry.get("block_message", ""),
            rule_pack=str(entry.get("rule_pack", "") or ""),
            rules=_merge_guardrail_rules(entry.get("rules")),
            enabled=enabled,
            block_at=normalize_guardrail_level(entry.get("block_at")),
            alert_at=normalize_guardrail_level(entry.get("alert_at")),
            cascade=_merge_cascade(entry.get("cascade")),
        )
    return out


def _merge_cascade(raw: Any) -> dict[str, Any]:
    """A ``guardrail.cascade`` block as written (a copy); not a mapping is unset."""
    return copy.deepcopy(raw) if isinstance(raw, dict) else {}


def _string_list(raw: Any) -> list[str]:
    if not isinstance(raw, list | tuple):
        return []
    return [str(item) for item in raw if str(item).strip()]


def _merge_guardrail_profiles(raw: Any) -> dict[str, GuardrailProfile]:
    """Parse ``guardrail.profiles`` (mirrors the Go unmarshal of
    ``map[string]GuardrailProfile``). Load only: validation is the gateway's."""
    if not isinstance(raw, dict) or not raw:
        return {}
    out: dict[str, GuardrailProfile] = {}
    for name, entry in raw.items():
        entry = entry if isinstance(entry, dict) else {}
        hilt_entry = entry.get("hilt")
        enabled_raw = entry.get("enabled")
        out[str(name)] = GuardrailProfile(
            description=str(entry.get("description", "") or ""),
            mode=str(entry.get("mode", "") or ""),
            block_at=normalize_guardrail_level(entry.get("block_at")),
            alert_at=normalize_guardrail_level(entry.get("alert_at")),
            hilt=_merge_hilt(hilt_entry) if isinstance(hilt_entry, dict) and hilt_entry else None,
            rule_pack=str(entry.get("rule_pack", "") or ""),
            rules=_merge_guardrail_rules(entry.get("rules")),
            block_message=str(entry.get("block_message", "") or ""),
            connectors=_merge_guardrail_connectors(entry.get("connectors"), profile=True),
            sandbox=_merge_openshell_admin(entry["sandbox"]) if isinstance(entry.get("sandbox"), dict) else None,
            routing=copy.deepcopy(entry["routing"]) if isinstance(entry.get("routing"), dict) else None,
            enabled=enabled_raw if isinstance(enabled_raw, bool) else None,
            hook_fail_mode=str(entry.get("hook_fail_mode", "") or ""),
            cascade=_merge_cascade(entry.get("cascade")),
            priority=_profile_priority(entry, str(name)),
            machine_overlay=str(entry.get("machine_overlay", "") or "").strip(),
        )
    return out


def _profile_priority(entry: dict[str, Any], name: str) -> int:
    """``guardrail.profiles.<p>.priority`` as an int (0 when absent).

    Refuse an invalid value before a load and save can silently remove it.
    Go decodes the same key into an int, and the closed schema bounds it.
    """
    if "priority" not in entry:
        return 0
    raw = entry["priority"]
    if isinstance(raw, bool) or not isinstance(raw, int):
        raise ValueError(f"guardrail.profiles[{_go_quote(name)}].priority: want an integer")
    if raw < 1 or raw > 1024:
        raise ValueError(f"guardrail.profiles[{_go_quote(name)}].priority: want an integer from 1 to 1024")
    return raw


def _merge_guardrail_profile_assignments(raw: Any) -> list[GuardrailProfileAssignment]:
    """Parse the ordered ``guardrail.profile_assignments`` list."""
    if not isinstance(raw, list | tuple):
        return []
    out: list[GuardrailProfileAssignment] = []
    for entry in raw:
        if not isinstance(entry, dict):
            continue
        match = entry.get("match") if isinstance(entry.get("match"), dict) else {}
        out.append(
            GuardrailProfileAssignment(
                profile=str(entry.get("profile", "") or ""),
                match=GuardrailProfileMatch(
                    groups=_string_list(match.get("groups")),
                    users=_string_list(match.get("users")),
                    connectors=_string_list(match.get("connectors")),
                    agents=_string_list(match.get("agents")),
                    substrate=_merge_profile_match_substrate(match.get("substrate")),
                ),
            )
        )
    return out


def _merge_profile_match_substrate(raw: Any) -> GuardrailProfileMatchSubstrate | None:
    if not isinstance(raw, dict):
        return None
    return GuardrailProfileMatchSubstrate(
        atespaces=_string_list(raw.get("atespaces")),
        templates=_string_list(raw.get("templates")),
        workloads=_string_list(raw.get("workloads")),
    )


def _normalize_llm_role(value: Any) -> str:
    """Coerce a YAML-loaded value to one of "", "judge_only", or
    "judge_and_agent". Anything else collapses to "" so the wizard
    re-asks rather than silently honoring a typo.
    """
    if not isinstance(value, str):
        return ""
    v = value.strip().lower()
    if v in {"judge_only", "judge_and_agent"}:
        return v
    return ""


def _normalize_hook_fail_mode(value: Any) -> str:
    """Coerce a config-loaded value to one of the canonical hook fail-mode
    sentinels the gateway understands.

    Mirrors ``normalizeHookFailMode`` in
    ``internal/gateway/connector/subprocess.go``. Anything other than
    the explicit ``"open"`` sentinel collapses to ``"closed"`` so a
    typo in config.yaml never accidentally puts the agent into
    fail-OPEN mode at the hook failure boundary (CodeGuard rule
    codeguard-0-authorization-access-control: deny by default).
    A Secure Client config's unset value is resolved by
    :func:`_apply_secure_client_hook_fail_default`, not here.
    """
    if isinstance(value, str) and value.strip().lower() == "open":
        return "open"
    return "closed"


def _mark_openclaw_not_installed(cfg: Config) -> None:
    """Record that a claw.mode which only implies OpenClaw has no OpenClaw behind it.

    A config.yaml without a claw block loads ``claw.mode: openclaw``, and init
    wrote that default before 1.0.4. With a loopback gateway and no local
    OpenClaw, :meth:`Config.has_connector_configured` reports no connector,
    so status and the TUI name none (GAP-0568). An explicit fleet mode keeps
    the legacy connector. Mirrors the Go loader, which leaves a managed
    enterprise service as it was.
    """
    if _is_managed_enterprise_mode(cfg.deployment_mode):
        return
    if openclaw_implied_but_not_installed(cfg):
        object.__setattr__(cfg, "_openclaw_not_installed", True)


def _apply_secure_client_hook_fail_default(cfg: Config, raw: dict[str, Any]) -> None:
    """Secure Client exception to the fail-closed hook default (#1163).

    Hooks fail open by default only under Secure Client: a document that
    resolves to the Secure Client profile (``deployment_mode:
    managed_enterprise``, not the standalone profile and not a host the
    enterprise lifecycle published as standalone, as
    :func:`config_writer.secure_client_document`) loads an unset
    ``guardrail.hook_fail_mode`` as ``"open"`` and marks the guardrail so
    :meth:`GuardrailConfig.effective_hook_fail_mode` resolves independent of
    the guardrail mode. An explicit value, ``"closed"`` included, is kept.
    Every other install keeps the fail-closed default. The Secure Client
    config is administrator-owned (local writers refuse it), so the gateway
    remains the authority; this only keeps CLI reporting in step with it.
    """
    from defenseclaw import config_writer

    if not config_writer.secure_client_document(raw):
        return
    try:
        object.__setattr__(cfg.guardrail, "_secure_client", True)
    except (AttributeError, TypeError):  # a test double without attributes
        return
    guardrail_raw = raw.get("guardrail")
    configured = guardrail_raw.get("hook_fail_mode") if isinstance(guardrail_raw, dict) else None
    if not str(configured or "").strip():
        # The value the document runs with, not one it saves: the tracked
        # setter would make config.yaml look as if it set the mode, and every
        # reader would report "configured: open" for an unset key (GAP-0719).
        object.__setattr__(cfg.guardrail, "hook_fail_mode", "open")


def _merge_hilt(raw: dict[str, Any] | None) -> HILTConfig:
    if not raw:
        return HILTConfig()
    return HILTConfig(
        enabled=bool(raw.get("enabled", False)),
        min_severity=str(raw.get("min_severity", "HIGH") or "HIGH").upper(),
    )


def _merge_code_ast(raw: Any) -> CodeASTConfig:
    languages = _mapping(_mapping(raw).get("languages"))
    return CodeASTConfig(
        languages=CodeASTLanguagesConfig(
            python=_optional_bool(languages.get("python")),
            javascript=_optional_bool(languages.get("javascript")),
            perl=_optional_bool(languages.get("perl")),
            ruby=_optional_bool(languages.get("ruby")),
            powershell=_optional_bool(languages.get("powershell")),
        )
    )


def _merge_secret_flow(raw: dict[str, Any] | None) -> SecretFlowConfig:
    if not isinstance(raw, dict):
        return SecretFlowConfig()
    label_raw = raw.get("label_sets") or {}
    sink_raw = raw.get("sink_action") or {}
    mem_raw = raw.get("memory") or {}
    allow_raw = raw.get("destination_allowlist", [])
    allow = (
        [str(v).strip() for v in allow_raw if str(v).strip()]
        if isinstance(allow_raw, list | tuple)
        else []
    )
    return SecretFlowConfig(
        label_sets=SecretFlowLabelSets(
            credentials=bool(label_raw.get("credentials", True)),
            extra_path_globs=_string_list(label_raw.get("extra_path_globs")),
            extra_secret_patterns=_string_list(label_raw.get("extra_secret_patterns")),
        ),
        sink_action=SecretFlowSinkAction(
            default=str(sink_raw.get("default", "alert") or "alert"),
            strict=str(sink_raw.get("strict", "block") or "block"),
        ),
        reencodings=bool(raw.get("reencodings", True)),
        memory=SecretFlowMemory(
            max_labeled_paths=int(mem_raw.get("max_labeled_paths", 512) or 512),
            max_value_digests=int(mem_raw.get("max_value_digests", 256) or 256),
        ),
        destination_allowlist=allow,
    )


def _merge_mcp_scanner(raw: Any) -> MCPScannerConfig:
    """Parse the mcp_scanner block."""
    if isinstance(raw, dict):
        return MCPScannerConfig(
            analyzers=_mcp_analyzers_text(raw.get("analyzers", "auto")),
            scan_prompts=raw.get("scan_prompts", False),
            scan_resources=raw.get("scan_resources", False),
            scan_instructions=raw.get("scan_instructions", False),
            llm=_merge_llm(raw.get("llm")),
            judge_source=str(raw.get("judge_source", "") or ""),
            yara=_merge_mcp_scanner_yara(raw.get("yara")),
            unverified_server=str(raw.get("unverified_server", "") or ""),
        )
    return MCPScannerConfig()


# ---------------------------------------------------------------------------
# config_version 9 loaders (load only: the gateway validates and compiles).
# ---------------------------------------------------------------------------


def _mapping(raw: Any) -> dict[str, Any]:
    return raw if isinstance(raw, dict) else {}


def _int_or_zero(raw: Any) -> int:
    return raw if isinstance(raw, int) and not isinstance(raw, bool) else 0


def _optional_bool(raw: Any) -> bool | None:
    return raw if isinstance(raw, bool) else None


def _merge_asset_file_ref(raw: Any) -> AssetFileRef:
    raw = _mapping(raw)
    return AssetFileRef(path=str(raw.get("path", "") or ""), digest=str(raw.get("digest", "") or ""))


def _merge_admission_actions(raw: Any) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for severity, action in _mapping(raw).items():
        if isinstance(action, str):
            out[str(severity)] = action
        elif isinstance(action, dict):
            out[str(severity)] = {str(k): str(v) for k, v in action.items()}
    return out


def _merge_admission_scanner_overrides(raw: Any) -> dict[str, dict[str, Any]]:
    return {str(name): _merge_admission_actions(actions) for name, actions in _mapping(raw).items()}


def _merge_admission_asset_type(raw: Any) -> AdmissionAssetType:
    raw = _mapping(raw)
    first_party: list[AdmissionFirstParty] | None = None if raw.get("first_party_allow_list") is None else []
    for entry in raw.get("first_party_allow_list") or []:
        if isinstance(entry, dict):
            first_party.append(
                AdmissionFirstParty(
                    name=str(entry.get("name", "") or ""),
                    source_path_contains=_string_list(entry.get("source_path_contains")),
                    reason=str(entry.get("reason", "") or ""),
                )
            )
    return AdmissionAssetType(
        scan_on_install=_optional_bool(raw.get("scan_on_install")),
        allow_list_bypass_scan=_optional_bool(raw.get("allow_list_bypass_scan")),
        actions=_merge_admission_actions(raw.get("actions")),
        scanner_overrides=_merge_admission_scanner_overrides(raw.get("scanner_overrides")),
        first_party_allow_list=first_party,
    )


def _merge_admission(raw: Any) -> AdmissionConfig:
    raw = _mapping(raw)
    return AdmissionConfig(
        defaults=_merge_admission_asset_type(raw.get("defaults")),
        skill=_merge_admission_asset_type(raw.get("skill")),
        mcp=_merge_admission_asset_type(raw.get("mcp")),
        plugin=_merge_admission_asset_type(raw.get("plugin")),
    )


def _merge_custom_rule_packs(raw: Any) -> dict[str, CustomRulePack]:
    out: dict[str, CustomRulePack] = {}
    for name, entry in _mapping(raw).items():
        entry = _mapping(entry)
        out[str(name)] = CustomRulePack(
            path=str(entry.get("path", "") or ""),
            digest=str(entry.get("digest", "") or ""),
        )
    return out


def _merge_guardrail_rules(raw: Any) -> GuardrailRulesConfig | None:
    """Parse a ``rules`` block; ``None`` when absent (inherit)."""
    if not isinstance(raw, dict):
        return None
    suppressions = [
        GuardrailRuleSuppression(
            id=str(entry.get("id", "") or ""),
            finding_pattern=str(entry.get("finding_pattern", "") or ""),
            entity_pattern=str(entry.get("entity_pattern", "") or ""),
            reason=str(entry.get("reason", "") or ""),
        )
        for entry in raw.get("suppressions") or []
        if isinstance(entry, dict)
    ]
    sensitive_tools = [
        GuardrailSensitiveTool(
            name=str(entry.get("name", "") or ""),
            result_inspection=_optional_bool(entry.get("result_inspection")),
            judge_result=_optional_bool(entry.get("judge_result")),
            min_entities_for_alert=_int_or_zero(entry.get("min_entities_for_alert")),
        )
        for entry in raw.get("sensitive_tools") or []
        if isinstance(entry, dict)
    ]
    return GuardrailRulesConfig(
        protections=_string_list(raw.get("protections")),
        enable=_string_list(raw.get("enable")),
        disable=_string_list(raw.get("disable")),
        severity_overrides={str(k): str(v) for k, v in _mapping(raw.get("severity_overrides")).items()},
        suppressions=suppressions,
        sensitive_tools=sensitive_tools,
    )


def _merge_asset_tool_policy(raw: Any) -> AssetToolPolicy:
    raw = _mapping(raw)

    def rules(value: Any) -> list[AssetPolicyToolRule]:
        return [
            AssetPolicyToolRule(
                name=str(entry.get("name", "") or ""),
                connector=str(entry.get("connector", "") or ""),
                reason=str(entry.get("reason", "") or ""),
            )
            for entry in value or []
            if isinstance(entry, dict)
        ]

    return AssetToolPolicy(allowed=rules(raw.get("allowed")), denied=rules(raw.get("denied")))


def _merge_llm_providers(raw: Any) -> LLMProvidersConfig:
    raw = _mapping(raw)
    custom = []
    for entry in raw.get("custom") or []:
        if not isinstance(entry, dict):
            continue
        tls_raw = entry.get("tls")
        custom.append(
            LLMCustomProvider(
                name=str(entry.get("name", "") or ""),
                domains=_string_list(entry.get("domains")),
                profile_id=str(entry.get("profile_id", "") or ""),
                env_keys=_string_list(entry.get("env_keys")),
                base_provider_type=str(entry.get("base_provider_type", "") or ""),
                base_url=str(entry.get("base_url", "") or ""),
                allowed_requests=_string_list(entry.get("allowed_requests")),
                available_models=_string_list(entry.get("available_models")),
                request_path_overrides={
                    str(k): str(v) for k, v in _mapping(entry.get("request_path_overrides")).items()
                },
                tls=(
                    LLMCustomProviderTLS(
                        ca_cert_file=str(tls_raw.get("ca_cert_file", "") or ""),
                        insecure_skip_verify=tls_raw.get("insecure_skip_verify") is True,
                    )
                    if isinstance(tls_raw, dict)
                    else None
                ),
                bedrock=_merge_bedrock(entry.get("bedrock")),
                vertex=_merge_vertex(entry.get("vertex")),
                azure=_merge_azure(entry.get("azure")),
                extra_headers={str(k): str(v) for k, v in _mapping(entry.get("extra_headers")).items()},
            )
        )
    ports = [port for port in raw.get("ollama_ports") or [] if isinstance(port, int) and not isinstance(port, bool)]
    return LLMProvidersConfig(custom=custom, ollama_ports=ports)


def _optional_number(raw: Any, kind: type) -> Any:
    if raw is None or isinstance(raw, bool):
        return None
    try:
        return kind(raw)
    except (TypeError, ValueError):
        return None


def _duration_text(raw: Any) -> str:
    """A ``duration`` value as written: a Go duration string, or integer
    seconds kept as their text."""
    if raw is None or isinstance(raw, bool):
        return ""
    return str(raw).strip()


def _merge_substrate(raw: Any) -> SubstrateConfig:
    """Build :class:`SubstrateConfig` from the YAML ``substrate:`` block.
    Load only: validation is the gateway's."""
    raw = _mapping(raw)
    api = _mapping(raw.get("api"))
    ident = _mapping(raw.get("identity"))
    if str(ident.get("actor_cert_oid", "") or ""):
        # Retired (GAP-0723): nothing reads it and no value is checked, the
        # same warning as the Go loader (warnRetiredSubstrateKeys).
        _log.warning(
            "substrate.identity.actor_cert_oid is retired and ignored; remove it from config.yaml "
            "(it stops loading in 1.0.14)"
        )
    oidc = _mapping(ident.get("oidc"))
    services = _mapping(raw.get("services"))
    unattended = _mapping(raw.get("unattended"))
    interactive = _mapping(raw.get("interactive"))
    port_forward = _mapping(interactive.get("port_forward"))
    mcp_bridge = _mapping(interactive.get("mcp_bridge"))
    limits = _mapping(raw.get("rate_limits"))
    usage = _mapping(raw.get("usage"))
    extproc = _mapping(raw.get("extproc"))
    llm = _mapping(raw.get("llm"))
    egress = _mapping(raw.get("egress"))
    launchers: dict[str, list[str]] = {}
    for profile, spaces in _mapping(raw.get("launcher_atespaces")).items():
        launchers[str(profile)] = _string_list(spaces)
    secrets = []
    for item in raw.get("secrets") or []:
        item = _mapping(item)
        inject = _mapping(item.get("inject"))
        secrets.append(
            SubstrateSecret(
                name=str(item.get("name", "") or ""),
                source=str(item.get("source", "") or ""),
                inject=SubstrateSecretInject(
                    hosts=_string_list(inject.get("hosts")),
                    header=str(inject.get("header", "") or ""),
                    prefix=str(inject.get("prefix", "") or ""),
                    placeholder=str(inject.get("placeholder", "") or ""),
                    allow_echo=bool(inject.get("allow_echo", False)),
                ),
                scope=str(item.get("scope", "") or ""),
                profiles=_string_list(item.get("profiles")),
            )
        )
    packs = egress.get("ecosystem_packs")
    self_service = _mapping(raw.get("self_service_secrets"))
    return SubstrateConfig(
        enabled=raw.get("enabled") is True,
        api=SubstrateAPIConfig(
            address=str(api.get("address", "") or ""),
            server_name=str(api.get("server_name", "") or ""),
            ca_file=str(api.get("ca_file", "") or ""),
            auth=str(api.get("auth", "") or ""),
            token_file=str(api.get("token_file", "") or ""),
            credential_bundle=str(api.get("credential_bundle", "") or ""),
        ),
        supported_versions=str(raw.get("supported_versions", "") or ""),
        identity=SubstrateIdentityConfig(
            issuer=str(ident.get("issuer", "") or ""),
            audience=str(ident.get("audience", "") or ""),
            token_lifetime_seconds=_optional_number(ident.get("token_lifetime_seconds"), int),
            actor_cert_oid=str(ident.get("actor_cert_oid", "") or ""),
            keys_url=str(ident.get("keys_url", "") or ""),
            keys_ca_file=str(ident.get("keys_ca_file", "") or ""),
            oidc=SubstrateOIDCConfig(
                issuer=str(oidc.get("issuer", "") or ""),
                client_id=str(oidc.get("client_id", "") or ""),
                groups_claim=str(oidc.get("groups_claim", "") or ""),
            ),
            workload_oidc=[
                SubstrateWorkloadOIDCConfig(
                    issuer=str(_mapping(w).get("issuer", "") or ""),
                    audience=str(_mapping(w).get("audience", "") or ""),
                    subject=str(_mapping(w).get("subject", "") or ""),
                    claims={
                        str(k): str(v)
                        for k, v in (_mapping(_mapping(w).get("claims")) or {}).items()
                    },
                )
                for w in ident.get("workload_oidc") or []
            ],
            admin_groups=_string_list(ident.get("admin_groups")),
            revocation=SubstrateRevocationConfig(
                enabled=_optional_bool(_mapping(ident.get("revocation")).get("enabled")),
                sync_interval=str(_mapping(ident.get("revocation")).get("sync_interval", "") or ""),
                max_stale=str(_mapping(ident.get("revocation")).get("max_stale", "") or ""),
                max_tokens_per_person=_optional_number(
                    _mapping(ident.get("revocation")).get("max_tokens_per_person"), int
                ),
            ),
            kube_sign_in=_optional_bool(ident.get("kube_sign_in")),
        ),
        services=SubstrateServicesConfig(
            actor=str(services.get("actor", "") or ""),
            admin=str(services.get("admin", "") or ""),
        ),
        launcher_atespaces=launchers,
        require_attested_templates=_optional_bool(raw.get("require_attested_templates")),
        templates=_merge_substrate_templates(raw.get("templates")),
        default_sandbox_class=str(raw.get("default_sandbox_class", "") or ""),
        idle_suspend_after=_duration_text(raw.get("idle_suspend_after")),
        idle_suspend_without_cpu=_optional_bool(raw.get("idle_suspend_without_cpu")),
        chain_egress_action=str(raw.get("chain_egress_action", "") or ""),
        relay_tls=str(raw.get("relay_tls", "") or ""),
        relay_cert_reissue=str(raw.get("relay_cert_reissue", "") or ""),
        workspace_max_bytes=_optional_number(raw.get("workspace_max_bytes"), int),
        launcher=SubstrateLauncherConfig(
            key_replay=str(_mapping(raw.get("launcher")).get("key_replay", "") or ""),
            upload_scan=SubstrateUploadScanConfig(
                max_file_bytes=_optional_number(
                    _mapping(_mapping(raw.get("launcher")).get("upload_scan")).get("max_file_bytes"), int
                ),
                time_budget=_duration_text(
                    _mapping(_mapping(raw.get("launcher")).get("upload_scan")).get("time_budget")
                ),
                secret_action=str(
                    _mapping(_mapping(raw.get("launcher")).get("upload_scan")).get("secret_action", "") or ""
                ),
                placeholder_form=str(
                    _mapping(_mapping(raw.get("launcher")).get("upload_scan")).get("placeholder_form", "") or ""
                ),
            ),
        ),
        files=SubstrateFilesConfig(
            push=_optional_bool(_mapping(raw.get("files")).get("push")),
            sync=_optional_bool(_mapping(raw.get("files")).get("sync")),
        ),
        git=_merge_substrate_git(_mapping(raw.get("git"))),
        unattended=SubstrateUnattendedConfig(
            asks=str(unattended.get("asks", "") or ""),
            ask_timeout=_duration_text(unattended.get("ask_timeout")),
            telemetry_sampling=_optional_number(unattended.get("telemetry_sampling"), float),
        ),
        interactive=SubstrateInteractiveConfig(
            port_forward=SubstratePortForwardConfig(
                enabled=str(port_forward.get("enabled", "") or ""),
                ports=str(port_forward.get("ports", "") or ""),
                max_streams=_optional_number(port_forward.get("max_streams"), int),
            ),
            mcp_bridge=SubstrateMCPBridgeConfig(
                enabled=str(mcp_bridge.get("enabled", "") or ""),
                max_servers=_optional_number(mcp_bridge.get("max_servers"), int),
                message_max_bytes=_optional_number(mcp_bridge.get("message_max_bytes"), int),
            ),
            idle_close=_duration_text(interactive.get("idle_close")),
        ),
        rate_limits=SubstrateRateLimitsConfig(
            per_actor_rps=_optional_number(limits.get("per_actor_rps"), float),
            per_atespace_rps=_optional_number(limits.get("per_atespace_rps"), float),
        ),
        usage=SubstrateUsageConfig(
            enabled=_optional_bool(usage.get("enabled")),
            sync_interval=_duration_text(usage.get("sync_interval")),
        ),
        extproc=_merge_substrate_extproc(extproc),
        skills=_merge_substrate_skills(raw.get("skills")),
        llm=SubstrateLLMConfig(
            providers=_string_list(llm.get("providers")),
            credential=SubstrateLLMCredentialConfig(
                provider_uri=str(_mapping(llm.get("credential")).get("provider_uri", "") or ""),
            ),
            bedrock_models=_string_list(llm.get("bedrock_models")),
        ),
        egress=SubstrateEgressConfig(
            allow=_string_list(egress.get("allow")),
            ecosystem_packs=None if packs is None else _string_list(packs),
            registries=_string_list(egress.get("registries")),
            no_swap_hosts=_string_list(egress.get("no_swap_hosts")),
        ),
        secrets=secrets,
        self_service_secrets=SubstrateSelfServiceSecretsConfig(
            mode=str(self_service.get("mode", "") or ""),
            namespace=str(self_service.get("namespace", "") or ""),
            provider=str(self_service.get("provider", "") or ""),
            max_per_person=_int_or_zero(self_service.get("max_per_person")),
            outside_templates=str(self_service.get("outside_templates", "") or ""),
            ask_timeout=str(self_service.get("ask_timeout", "") or ""),
            allow_echo_bindings=bool(self_service.get("allow_echo_bindings", False)),
        ),
        secret_templates=[
            SubstrateSecretTemplate(
                name=str(t.get("name", "") or ""),
                hosts=None if t.get("hosts") is None else _string_list(t.get("hosts")),
                header=str(t.get("header", "") or ""),
                form=str(t.get("form", "") or ""),
                basic_user=str(t.get("basic_user", "") or ""),
                profiles=_string_list(t.get("profiles")),
                registry=str(t.get("registry", "") or ""),
            )
            for t in (_mapping(x) for x in (raw.get("secret_templates") or []))
        ],
        allow_passthrough_for=_string_list(raw.get("allow_passthrough_for")),
        admin=_merge_openshell_admin(raw.get("admin")),
        bundles=_merge_substrate_bundles(raw.get("bundles")),
        activity=_merge_substrate_activity(raw.get("activity")),
    )


def _merge_substrate_activity(raw: Any) -> SubstrateActivityConfig:
    raw = _mapping(raw)
    return SubstrateActivityConfig(
        status_window=_duration_text(raw.get("status_window")),
        notifications=str(raw.get("notifications", "") or ""),
    )


def _merge_substrate_git(raw: dict[str, Any]) -> SubstrateGitConfig:
    rewrite = raw.get("https_rewrite")
    pairs: list[dict[str, str]] | None = None
    if isinstance(rewrite, list):
        pairs = [
            {"from": r["from"], "to": r["to"]}
            for r in rewrite
            if isinstance(r, dict)
            and isinstance(r.get("from"), str)
            and isinstance(r.get("to"), str)
            and r["to"].endswith("/")
        ]
    return SubstrateGitConfig(
        https_rewrite=pairs,
        submodules=_optional_bool(raw.get("submodules")),
        lfs=_optional_bool(raw.get("lfs")),
        push_branch=raw.get("push_branch") if isinstance(raw.get("push_branch"), str) else "",
    )


def _merge_substrate_skills(raw: Any) -> SubstrateSkillsConfig:
    raw = _mapping(raw)
    scan = _mapping(raw.get("scan"))
    return SubstrateSkillsConfig(
        scan=SubstrateSkillsScanConfig(
            enabled=_optional_bool(scan.get("enabled")),
            timeout=_duration_text(scan.get("timeout")),
        ),
        pending_wait=_duration_text(raw.get("pending_wait")),
    )


def _merge_substrate_bundles(raw: Any) -> SubstrateBundlesConfig:
    raw = _mapping(raw)
    return SubstrateBundlesConfig(
        enabled=raw.get("enabled") is True,
        anchors_file=str(raw.get("anchors_file", "") or ""),
        inbox=str(raw.get("inbox", "") or ""),
        refresh_interval=_duration_text(raw.get("refresh_interval")),
        oci=_merge_substrate_bundle_oci(raw.get("oci")),
    )


def _merge_substrate_bundle_oci(raw: Any) -> SubstrateBundleOCIConfig:
    raw = _mapping(raw)
    stages = raw.get("stages")
    return SubstrateBundleOCIConfig(
        enabled=raw.get("enabled") is True,
        credentials_file=str(raw.get("credentials_file", "") or ""),
        ca_file=str(raw.get("ca_file", "") or ""),
        auth_hosts=[str(h) for h in (raw.get("auth_hosts") or []) if isinstance(h, str)],
        timeout=_duration_text(raw.get("timeout")),
        stages=[
            SubstrateBundleOCIStage(
                stage=str(s.get("stage", "") or ""),
                ref=str(s.get("ref", "") or ""),
                atespaces=[str(a) for a in (s.get("atespaces") or []) if isinstance(a, str)],
            )
            for s in (stages if isinstance(stages, list) else [])
            if isinstance(s, dict)
        ],
    )


def _merge_substrate_templates(raw: Any) -> SubstrateTemplatesConfig:
    t = _mapping(raw)
    generation = _optional_number(t.get("min_policy_generation"), int)
    return SubstrateTemplatesConfig(
        trust_anchors=str(t.get("trust_anchors", "") or ""),
        min_policy_generation=int(generation or 0),
        max_age=_duration_text(t.get("max_age")),
        allow_unverified_base=t.get("allow_unverified_base") is True,
        allowed_images=_string_list(t.get("allowed_images")),
        profile_images={str(k): _string_list(v) for k, v in _mapping(t.get("profile_images")).items()},
        volume_images=_string_list(t.get("volume_images")),
        plain_http_registries=_string_list(t.get("plain_http_registries")),
        revoked_digests=_string_list(t.get("revoked_digests")),
        registry_auth=SubstrateRegistryAuthConfig(
            docker_config=str(_mapping(t.get("registry_auth")).get("docker_config", "") or ""),
            ecr_hosts=_string_list(_mapping(t.get("registry_auth")).get("ecr_hosts")),
        ),
    )


def _merge_substrate_extproc(extproc: dict[str, Any]) -> SubstrateExtprocConfig:
    uid = _mapping(extproc.get("uid"))
    chain = _mapping(extproc.get("chain"))
    judge = _mapping(extproc.get("judge"))
    return SubstrateExtprocConfig(
        enabled=_optional_bool(extproc.get("enabled")),
        failure_mode=str(extproc.get("failure_mode", "") or ""),
        body_inspection=str(extproc.get("body_inspection", "") or ""),
        body_max_bytes=_optional_number(extproc.get("body_max_bytes"), int),
        mcp_hosts=_string_list(extproc.get("mcp_hosts")),
        body_hosts=_string_list(extproc.get("body_hosts")),
        cluster_domains=_string_list(extproc.get("cluster_domains")),
        actor_trust_domain=str(extproc.get("actor_trust_domain", "") or ""),
        egress_peers=_string_list(extproc.get("egress_peers")),
        request_access=str(extproc.get("request_access", "") or ""),
        log_headers=extproc.get("log_headers") is True,
        redact_headers=_string_list(extproc.get("redact_headers")),
        blocklist_files=_string_list(extproc.get("blocklist_files")),
        actor_secrets_dir=str(extproc.get("actor_secrets_dir", "") or ""),
        uid=SubstrateExtprocUIDConfig(
            cache_ttl=_duration_text(uid.get("cache_ttl")), stale_max=_duration_text(uid.get("stale_max"))
        ),
        chain=SubstrateExtprocChainConfig(
            check_budget=_duration_text(chain.get("check_budget")),
            send_budget=_duration_text(chain.get("send_budget")),
            queue_size=_optional_number(chain.get("queue_size"), int),
            failure_mode=str(chain.get("failure_mode", "") or ""),
        ),
        ask=SubstrateExtprocAskConfig(hold=_duration_text(_mapping(extproc.get("ask")).get("hold"))),
        judge=SubstrateExtprocJudgeConfig(
            url=str(judge.get("url", "") or ""),
            token_file=str(judge.get("token_file", "") or ""),
            ca_file=str(judge.get("ca_file", "") or ""),
            timeout=_duration_text(judge.get("timeout")),
        ),
        dlp=SubstrateExtprocDLPConfig(
            credential_headers=str(_mapping(extproc.get("dlp")).get("credential_headers", "") or "")
        ),
        rate_limits=SubstrateExtprocRateLimitsConfig(
            per_actor_rps=_optional_number(_mapping(extproc.get("rate_limits")).get("per_actor_rps"), float)
        ),
    )


def _serialize_substrate(cfg: Config, d: dict[str, Any]) -> None:
    """Mirror Go's ``yaml:"substrate,omitempty"``: an untouched block is not
    written. Otherwise unset keys are dropped (``enabled`` stays, as Go
    writes it), an explicit empty ``egress.ecosystem_packs`` (no packs)
    stays, and ``admin`` keeps only the keys that are set."""
    if cfg.substrate == SubstrateConfig():
        d.pop("substrate", None)
        return
    block = d.get("substrate")
    if not isinstance(block, dict):
        return
    admin = block.get("admin")
    if isinstance(admin, dict):
        _strip_unset_sandbox_keys(admin)
    packs = (block.get("egress") or {}).get("ecosystem_packs")
    no_hosts = [
        i for i, t in enumerate(block.get("secret_templates") or []) if isinstance(t, dict) and t.get("hosts") == []
    ]
    pruned = _prune_unset(block)
    if pruned is _V8_MISSING:
        pruned = {}
    pruned["enabled"] = cfg.substrate.enabled
    extproc = pruned.get("extproc")
    if isinstance(extproc, dict):
        if extproc.get("log_headers") is False:  # Go omitempty
            extproc.pop("log_headers")
        if not extproc:
            pruned.pop("extproc")
    templates = pruned.get("templates")
    if isinstance(templates, dict):
        # Go omitempty: false and 0 are not written.
        if templates.get("allow_unverified_base") is False:
            templates.pop("allow_unverified_base")
        if templates.get("min_policy_generation") == 0:
            templates.pop("min_policy_generation")
        if not templates:
            pruned.pop("templates")
    bundles = pruned.get("bundles")
    if isinstance(bundles, dict):
        if bundles.get("enabled") is False:  # Go omitempty
            bundles.pop("enabled")
        oci = bundles.get("oci")
        if isinstance(oci, dict):
            # Go omitempty everywhere but stages[].stage and stages[].ref.
            for k in ("enabled", "credentials_file", "ca_file", "auth_hosts", "timeout", "stages"):
                if not oci.get(k):
                    oci.pop(k, None)
            for st in oci.get("stages", []):
                if isinstance(st, dict) and not st.get("atespaces"):
                    st.pop("atespaces", None)
            if not oci:
                bundles.pop("oci")
        if not bundles:
            pruned.pop("bundles")
    for sec in pruned.get("secrets") or []:
        inject = sec.get("inject") if isinstance(sec, dict) else None
        if isinstance(inject, dict) and inject.get("allow_echo") is False:  # Go omitempty
            inject.pop("allow_echo")
    self_service = pruned.get("self_service_secrets")
    if isinstance(self_service, dict):
        # Go omitempty: false and 0 are not written.
        if self_service.get("allow_echo_bindings") is False:
            self_service.pop("allow_echo_bindings")
        if self_service.get("max_per_person") == 0:
            self_service.pop("max_per_person")
        if not self_service:
            pruned.pop("self_service_secrets")
    if packs == []:
        pruned.setdefault("egress", {})["ecosystem_packs"] = []
    for i in no_hosts:  # an explicit hosts: [] stays (Go MarshalYAML)
        pruned["secret_templates"][i]["hosts"] = []
    d["substrate"] = pruned


def _merge_update(raw: Any) -> UpdateConfig:
    raw = _mapping(raw)
    return UpdateConfig(
        check=_optional_bool(raw.get("check")),
        channel=str(raw.get("channel", "") or ""),
        source=str(raw.get("source", "") or ""),
    )


def _merge_emergency_stop(raw: Any) -> EmergencyStopConfig:
    raw = _mapping(raw)
    layers_raw = _mapping(raw.get("layers"))
    enabled = _optional_bool(raw.get("enabled"))
    signed_inbox = _optional_bool(raw.get("signed_inbox"))
    return EmergencyStopConfig(
        enabled=True if enabled is None else enabled,
        signed_inbox=False if signed_inbox is None else signed_inbox,
        layers=EmergencyStopLayersConfig(
            sandbox=str(layers_raw.get("sandbox") or "auto").strip() or "auto",
            process=str(layers_raw.get("process") or "auto").strip() or "auto",
            kernel=str(layers_raw.get("kernel") or "auto").strip() or "auto",
            egress=str(layers_raw.get("egress") or "off").strip() or "off",
        ),
    )


def _merge_skill_scanner_analyzers(skill_raw: Any) -> SkillScannerAnalyzers:
    """``scanners.skill_scanner.analyzers``, with the v8 spellings a config_version 8
    source still holds (``use_virustotal``, ``use_aidefense``, ``virustotal_api_key_env``)
    folded in. Gateway-managed files are migrated on upgrade; a Secure Client document
    stays version 8. An ``analyzers`` key that is written wins. A version 9 source cannot
    carry the v8 keys."""
    skill_raw = _mapping(skill_raw)
    raw = _mapping(skill_raw.get("analyzers"))
    vt = _mapping(raw.get("virustotal"))
    aid = _mapping(raw.get("aidefense"))
    return SkillScannerAnalyzers(
        virustotal=SkillScannerVirusTotal(
            enabled=(vt["enabled"] if "enabled" in vt else skill_raw.get("use_virustotal")) is True,
            api_key_env=str(vt.get("api_key_env") or skill_raw.get("virustotal_api_key_env") or ""),
            upload_files=vt.get("upload_files") is True,
        ),
        aidefense=ScannerAnalyzerToggle(
            enabled=(aid["enabled"] if "enabled" in aid else skill_raw.get("use_aidefense")) is True
        ),
        osv=ScannerAnalyzerToggle(enabled=_mapping(raw.get("osv")).get("enabled") is True),
    )


def _merge_skill_scanner_timeouts(raw: Any) -> SkillScannerTimeouts:
    raw = _mapping(raw)
    return SkillScannerTimeouts(scan_s=_int_or_zero(raw.get("scan_s")))


def _mcp_analyzers_text(raw: Any) -> str:
    """The v8 comma-separated analyzers string; a v9 list is joined."""
    if isinstance(raw, list | tuple):
        return ",".join(str(item) for item in raw)
    return str(raw) if raw is not None else ""


def _merge_mcp_scanner_yara(raw: Any) -> MCPScannerYARAConfig:
    raw = _mapping(raw)
    return MCPScannerYARAConfig(
        include_bundled=_optional_bool(raw.get("include_bundled")),
        extra_rules=[_merge_asset_file_ref(entry) for entry in raw.get("extra_rules") or [] if isinstance(entry, dict)],
    )


def _snapshot_authoritative_dicts(raw: dict[str, Any]) -> dict[str, dict[str, Any]]:
    out: dict[str, dict[str, Any]] = {}
    for path in _AUTHORITATIVE_MODELED_DICT_PATHS:
        cur: Any = raw
        for part in path.split("."):
            if not isinstance(cur, dict):
                cur = {}
                break
            cur = cur.get(part, {})
        out[path] = dict(cur) if isinstance(cur, dict) else {}
    return out


def _snapshot_owned_nested_values(raw: dict[str, Any]) -> dict[str, Any]:
    """Record the loaded raw value of each _OWNED_NESTED_KEYS path.

    Paths absent from the file are simply omitted from the snapshot —
    absence (vs an explicit zero value) is what lets the merge's
    stale-writer rescue tell "this process never saw a value" apart
    from "this process loaded one and cleared it". The walk is
    structural (one dict level per path segment), so a literal YAML key
    that merely *contains* dots never satisfies a path here.
    """
    out: dict[str, Any] = {}
    for path in _OWNED_NESTED_KEYS:
        cur: Any = raw
        found = True
        parts = path.split(".")
        for part in parts[:-1]:
            cur = cur.get(part) if isinstance(cur, dict) else None
            if cur is None:
                found = False
                break
        if found and isinstance(cur, dict) and parts[-1] in cur:
            out[path] = cur[parts[-1]]
    return out


def _merge_webhooks(raw: list[dict[str, Any]] | None) -> list[WebhookConfig]:
    if not raw:
        return []
    webhooks: list[WebhookConfig] = []
    for entry in raw:
        if not isinstance(entry, dict):
            continue
        # Preserve nil-vs-zero for cooldown_seconds so round-tripping the
        # YAML matches Go's ``*int`` semantics (see WebhookConfig
        # docstring above).
        cd_raw = entry.get("cooldown_seconds", None)
        if cd_raw is None:
            cooldown: int | None = None
        else:
            try:
                cooldown = int(cd_raw)
            except (TypeError, ValueError):
                cooldown = None
            if cooldown is not None and cooldown < 0:
                cooldown = None
        webhooks.append(
            WebhookConfig(
                name=str(entry.get("name", "") or ""),
                url=entry.get("url", ""),
                type=entry.get("type", "generic"),
                secret_env=entry.get("secret_env", ""),
                room_id=entry.get("room_id", ""),
                min_severity=entry.get("min_severity", "HIGH"),
                events=entry.get("events", []),
                timeout_seconds=entry.get("timeout_seconds", 10),
                cooldown_seconds=cooldown,
                enabled=entry.get("enabled", False),
            )
        )
    return webhooks


def _merge_observability(raw: Any) -> ObservabilityConfig:
    """Parse the optional ``observability:`` block (D5b)."""
    if not isinstance(raw, dict):
        return ObservabilityConfig()
    return ObservabilityConfig(
        connectors=_merge_observability_connectors(raw.get("connectors")),
        tokenomics=_merge_tokenomics(raw.get("tokenomics")),
        pricing=_merge_pricing(raw.get("pricing")),
    )

def _opt_float(value: Any) -> float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    return float(value)


def _merge_rates(raw: Any, rates: type[PriceRates] = PriceRates, **extra: Any) -> Any:
    raw = raw if isinstance(raw, dict) else {}
    return rates(
        input_per_mtok=_opt_float(raw.get("input_per_mtok")),
        output_per_mtok=_opt_float(raw.get("output_per_mtok")),
        cache_read_per_mtok=_opt_float(raw.get("cache_read_per_mtok")),
        cache_write_per_mtok=_opt_float(raw.get("cache_write_per_mtok")),
        reasoning_per_mtok=_opt_float(raw.get("reasoning_per_mtok")),
        **extra,
    )


def _merge_long_context(raw: Any) -> PriceLongContext | None:
    """Parse one row's optional ``long_context`` tier; absent stays ``None``."""
    if not isinstance(raw, dict):
        return None
    above = raw.get("above_input_tokens")
    return _merge_rates(
        raw,
        PriceLongContext,
        above_input_tokens=above if isinstance(above, int) and not isinstance(above, bool) else 0,
    )


def _merge_pricing(raw: Any) -> PricingConfig:
    """Parse ``observability.pricing``. Absent keys stay absent; no price is invented."""
    if not isinstance(raw, dict):
        return PricingConfig()
    models = [
        _merge_rates(
            entry,
            PriceEntry,
            provider=str(entry.get("provider", "")),
            model=str(entry.get("model", "")),
            long_context=_merge_long_context(entry.get("long_context")),
        )
        for entry in (raw.get("models") or [])
        if isinstance(entry, dict)
    ]
    ai_defense = raw.get("ai_defense")
    return PricingConfig(
        version=str(raw.get("version", "") or ""),
        models=models,
        ai_defense_per_call_usd=_opt_float(ai_defense.get("per_call_usd")) if isinstance(ai_defense, dict) else None,
        unknown_model=str(raw.get("unknown_model", "") or "omit"),
        fallback=_merge_rates(raw.get("fallback")),
    )


def _merge_tokenomics(raw: Any) -> TokenomicsConfig:
    """Parse ``observability.tokenomics``. Off unless ``enabled: true``."""
    if not isinstance(raw, dict):
        return TokenomicsConfig()

    def child(key: str) -> dict[str, Any]:
        value = raw.get(key)
        return value if isinstance(value, dict) else {}

    native, cost, store, metrics = child("native_otel_import"), child("cost"), child("local_store"), child("metrics")
    labels = metrics.get("labels")
    return TokenomicsConfig(
        enabled=_coerce_bool(raw.get("enabled", False)),
        record_routing_provenance=_coerce_bool(raw.get("record_routing_provenance", True), default=True),
        roles=[str(r) for r in (raw.get("roles") or [])],
        native_claudecode=_coerce_bool(native.get("claudecode", True), default=True),
        native_codex=_coerce_bool(native.get("codex", True), default=True),
        cost_compute=_coerce_bool(cost.get("compute", True), default=True),
        cost_currency=str(cost.get("currency", "USD") or "USD"),
        cost_keep_reported=_coerce_bool(cost.get("keep_reported", True), default=True),
        local_store_enabled=_coerce_bool(store.get("enabled", False)),
        local_store_retention_days=int(store.get("retention_days", 30) or 30),
        metric_labels=(
            [str(x) for x in labels] if isinstance(labels, list) and labels else list(TOKENOMICS_METRIC_LABELS)
        ),
    )


def _merge_observability_connectors(
    raw: Any,
) -> dict[str, PerConnectorObservability]:
    """Parse the optional ``observability.connectors`` map (D5b).

    Mirrors :func:`_merge_asset_policy_connectors`. A non-mapping / empty
    value yields an empty dict (legacy global-only behavior). For each
    dimension, an absent key parses to ``None`` ("inherit global"); a
    present list (including an explicit empty list) parses to a list
    ("override", and ``[]`` suppresses global for that connector).
    """
    if not isinstance(raw, dict) or not raw:
        return {}
    out: dict[str, PerConnectorObservability] = {}
    for name, entry in raw.items():
        entry = entry if isinstance(entry, dict) else {}
        webhooks_raw = entry.get("webhooks")
        out[str(name)] = PerConnectorObservability(
            webhooks=(_merge_webhooks(webhooks_raw) if isinstance(webhooks_raw, list) else None),
        )
    return out


def _merge_acp(raw: Any) -> ACPConfig:
    if not isinstance(raw, dict):
        return ACPConfig()

    def _bindings(value: Any) -> dict[str, ACPBinding]:
        if not isinstance(value, dict):
            return {}
        return {
            str(name): ACPBinding(
                enabled=_coerce_bool(item.get("enabled", False)),
                profile=str(item.get("profile", "")),
            )
            for name, item in value.items()
            if isinstance(item, dict)
        }

    profiles: dict[str, ACPProfile] = {}
    profiles_raw = raw.get("profiles")
    if profiles_raw is None:
        profiles_raw = {}
    if not isinstance(profiles_raw, dict):
        raise ConfigVersionError("acp.profiles must be a mapping")
    for name, item in profiles_raw.items():
        if not isinstance(item, dict):
            continue
        profiles[str(name)] = ACPProfile(
            mode=str(item.get("mode", "")),
            fail_mode=str(item.get("fail_mode", "")),
            allowed_clients=[str(value) for value in (item.get("allowed_clients") or [])],
            allowed_agents=[str(value) for value in (item.get("allowed_agents") or [])],
            denied_methods=[str(value) for value in (item.get("denied_methods") or [])],
        )
    return ACPConfig(
        enabled=_coerce_bool(raw.get("enabled", False)),
        mode=str(raw.get("mode", "observe")),
        default_profile=str(raw.get("default_profile", "default")),
        clients=_bindings(raw.get("clients")),
        agents=_bindings(raw.get("agents")),
        bindings=_bindings(raw.get("bindings")),
        profiles=profiles,
    )


def _openshell_mapping(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _openshell_str(value: Any, default: str = "") -> str:
    if value is None:
        return default
    return str(value).strip()


def _openshell_int(value: Any, default: int = 0) -> int:
    if isinstance(value, bool):
        return default
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _openshell_optional_bool(value: Any) -> bool | None:
    # Tri-state: an absent/null key means "inherit" (pack) or "no constraint"
    # (admin), never False.
    if value is None:
        return None
    return _coerce_bool(value)


def _openshell_str_list(value: Any) -> list[str]:
    if not isinstance(value, list):
        return []
    return [str(item).strip() for item in value if item is not None and str(item).strip()]


def _openshell_int_list(value: Any) -> list[int]:
    if not isinstance(value, list):
        return []
    out: list[int] = []
    for item in value:
        if isinstance(item, bool):
            continue
        try:
            out.append(int(item))
        except (TypeError, ValueError):
            continue
    return out


def _merge_openshell_resources(raw: Any) -> SandboxResourcesConfig:
    raw = _openshell_mapping(raw)
    return SandboxResourcesConfig(
        cpu=_openshell_str(raw.get("cpu")),
        memory=_openshell_str(raw.get("memory")),
    )


def _merge_openshell_undo_ignored(raw: Any) -> SandboxUndoIgnoredConfig:
    """``sandbox.workdir.undo_ignored`` with the Go loader defaults for absent keys."""
    raw = _openshell_mapping(raw)
    dirs = raw.get("dirs")
    return SandboxUndoIgnoredConfig(
        enabled=_coerce_bool(raw.get("enabled", False)),
        max_mb=_openshell_int(raw.get("max_mb"), OPENSHELL_UNDO_IGNORED_MAX_MB),
        dirs=_openshell_str_list(dirs) if dirs is not None else list(OPENSHELL_UNDO_IGNORED_DIRS),
    )


def _merge_sandbox(raw: dict[str, Any] | None, data_dir: str = "") -> SandboxConfig:
    """Build :class:`SandboxConfig` from the raw ``sandbox:`` mapping in the
    config_version 10 shape (the loader maps an older ``openshell:`` block
    first, :func:`defenseclaw.sandbox_keys.sandbox_view`).

    Loader defaults mirror ``setDefaults`` in internal/config/config.go. The
    legacy sub-keys ``policy_dir``, ``version``, ``auto_pair`` and
    ``host_networking`` are accepted by the schema and deliberately ignored.
    """
    raw = _openshell_mapping(raw)
    backend = _openshell_mapping(raw.get("openshell"))
    box = _openshell_mapping(raw.get("box"))
    box_decision_log = _openshell_mapping(box.get("decision_log"))
    pack_dir_default = os.path.join(data_dir, "policies", "sandbox") if data_dir else ""
    gateway = _openshell_mapping(backend.get("gateway"))
    workdir = _openshell_mapping(raw.get("workdir"))
    egress = _openshell_mapping(raw.get("egress"))
    image = _openshell_mapping(backend.get("image"))
    approvals = _openshell_mapping(raw.get("approvals"))
    vault_raw = _openshell_mapping(raw.get("vault"))
    mcp = _openshell_mapping(raw.get("mcp"))
    harness_versions = _openshell_mapping(image.get("harness_versions"))
    return SandboxConfig(
        enabled=_coerce_bool(raw.get("enabled", False)),
        backend=_openshell_str(raw.get("backend")) or "openshell",
        ingress_port=_openshell_int(raw.get("ingress_port")),
        pack=_openshell_str(raw.get("pack")),
        # Only an absent key takes the default: an explicit empty pack_dir
        # means no custom packs, as in Go.
        pack_dir=_openshell_str(raw.get("pack_dir"), pack_dir_default),
        profile=_openshell_str(raw.get("profile")),
        yolo=_openshell_optional_bool(raw.get("yolo")),
        llm=_openshell_str(raw.get("llm")) or "auto",
        workdir=SandboxWorkdirConfig(
            mode=_openshell_str(workdir.get("mode")),
            masks=_openshell_str_list(workdir.get("masks")),
            unmask=_openshell_str_list(workdir.get("unmask")),
            max_upload_mb=_openshell_int(workdir.get("max_upload_mb")),
            git_depth=_openshell_int(workdir.get("git_depth"), 200),
            on_exit=_openshell_str(workdir.get("on_exit")) or "ask",
            undo_ignored=_merge_openshell_undo_ignored(workdir.get("undo_ignored")),
        ),
        egress=SandboxEgressConfig(
            block=_openshell_str_list(egress.get("block")),
            allow=_openshell_str_list(egress.get("allow")),
            ports=_openshell_int_list(egress.get("ports")),
            large_upload_mb=_openshell_int(egress.get("large_upload_mb")),
            block_large_uploads=_coerce_bool(egress.get("block_large_uploads", False)),
            feed=_openshell_str(egress.get("feed")),
            unblocked=_openshell_str_list(egress.get("unblocked")),
        ),
        approvals=SandboxApprovalsConfig(
            debounce_ms=_openshell_int(approvals.get("debounce_ms"), 3000),
            agent_proposals=_openshell_optional_bool(approvals.get("agent_proposals")),
        ),
        vault=SandboxVaultConfig(
            auto_capture=_openshell_optional_bool(vault_raw.get("auto_capture")),
        ),
        resources=_merge_openshell_resources(raw.get("resources")),
        harnesses=_openshell_str_list(raw.get("harnesses")),
        wrappers=_openshell_str_list(raw.get("wrappers")),
        mcp=SandboxMCPConfig(
            import_=_openshell_optional_bool(mcp.get("import")),
            host_ports=_openshell_int_list(mcp.get("host_ports")),
        ),
        admin=_merge_openshell_admin(raw.get("admin")),
        openshell=SandboxOpenShellConfig(
            binary=_openshell_str(backend.get("binary")) or "openshell",
            gateway=OpenShellGatewayConfig(
                name=_openshell_str(gateway.get("name")),
                workspace=_openshell_str(gateway.get("workspace")),
            ),
            egress_port=_openshell_int(backend.get("egress_port")),
            keep_headless=_coerce_bool(backend.get("keep_headless", False)),
            image=OpenShellImageConfig(
                base=_openshell_str(image.get("base")),
                supervisor=_openshell_str(image.get("supervisor")),
                sandbox_runtime=_openshell_str(image.get("sandbox_runtime")),
                pull_policy=_openshell_str(image.get("pull_policy")),
                registry_prefix=_openshell_str(image.get("registry_prefix")),
                harness_versions={str(k): str(v) for k, v in harness_versions.items() if v is not None},
            ),
            upstream_telemetry=_coerce_bool(backend.get("upstream_telemetry", False)),
            token_delivery=_openshell_str(backend.get("token_delivery")) or "provider",
            trusted_ca_bundle=_openshell_str(backend.get("trusted_ca_bundle")),
        ),
        box=SandboxBoxConfig(
            binary=_openshell_str(box.get("binary")),
            data_dir=_openshell_str(box.get("data_dir")),
            decision_log=SandboxBoxDecisionLogConfig(
                allows=_coerce_bool(box_decision_log.get("allows", False)),
            ),
        ),
    )


def _openshell_optional_str_list(value: Any) -> list[str] | None:
    """A list whose absence means "no constraint": None when unset, the
    entries (possibly none) otherwise."""
    if value is None:
        return None
    return _openshell_str_list(value)


def _merge_openshell_admin(raw: Any) -> SandboxAdminConfig:
    """Parse ``sandbox.admin`` or a profile's ``sandbox`` section (one type,
    as Go ``SandboxAdminConfig``)."""
    admin = _openshell_mapping(raw)
    return SandboxAdminConfig(
        required_pack=_openshell_str(admin.get("required_pack")),
        required_pack_digest=_openshell_str(admin.get("required_pack_digest")),
        min_profile=_openshell_str(admin.get("min_profile")),
        allow_yolo=_openshell_optional_bool(admin.get("allow_yolo")),
        allow_mount=_openshell_optional_bool(admin.get("allow_mount")),
        allow_host_ports=_openshell_optional_bool(admin.get("allow_host_ports")),
        allow_unblock=_openshell_optional_bool(admin.get("allow_unblock")),
        allow_learn_mode=_openshell_optional_bool(admin.get("allow_learn_mode")),
        allowed_harnesses=_openshell_str_list(admin.get("allowed_harnesses")),
        egress_block=_openshell_str_list(admin.get("egress_block")),
        egress_allow_only=_openshell_str_list(admin.get("egress_allow_only")),
        block_large_uploads=_coerce_bool(admin.get("block_large_uploads", False)),
        require_copy_for=_openshell_str_list(admin.get("require_copy_for")),
        max_resources=_merge_openshell_resources(admin.get("max_resources")),
        locked=_openshell_str_list(admin.get("locked")),
        allowed=_openshell_optional_bool(admin.get("allowed")),
        required_for=_openshell_optional_str_list(admin.get("required_for")),
        when_unavailable=_openshell_str(admin.get("when_unavailable")),
        user_approvals=_openshell_str(admin.get("user_approvals")),
        allowed_credentials=_openshell_optional_str_list(admin.get("allowed_credentials")),
        on_silence=_openshell_str(admin.get("on_silence")),
        max_silence_after=_openshell_str(admin.get("max_silence_after")),
        process_tree=_openshell_optional_bool(admin.get("process_tree")),
        foreign_sandboxes=_openshell_str(admin.get("foreign_sandboxes")),
        allow_upstream_telemetry=_openshell_optional_bool(admin.get("allow_upstream_telemetry")),
        delete_stopped_after=_openshell_str(admin.get("delete_stopped_after")),
        request_access=str(admin.get("request_access") or ""),
        driver_fallback=_openshell_str(admin.get("driver_fallback")),
        runtimes=_openshell_optional_str_list(admin.get("runtimes")),
        sandbox_class=_openshell_str(admin.get("sandbox_class")),
        idle_suspend_after=_openshell_str(admin.get("idle_suspend_after")),
        idle_suspend_tasks=_openshell_optional_bool(admin.get("idle_suspend_tasks")),
        unattended_asks=_openshell_str(admin.get("unattended_asks")),
        git_push=_openshell_str(admin.get("git_push")),
        ask_timeout=_openshell_str(admin.get("ask_timeout")),
        actor_secrets=_openshell_optional_str_list(admin.get("actor_secrets")),
        ask_hosts=_openshell_optional_str_list(admin.get("ask_hosts")),
        url_rules=_sandbox_url_rules(admin.get("url_rules")),
    )


def _sandbox_url_rules(value: Any) -> list[dict[str, Any]] | None:
    """url_rules as written (None when unset), each entry with its known keys
    only, in Go's field order (SandboxURLRule)."""
    if value is None:
        return None
    out: list[dict[str, Any]] = []
    for rule in value if isinstance(value, list) else []:
        rule = rule if isinstance(rule, Mapping) else {}
        entry: dict[str, Any] = {}
        if rule.get("name"):
            entry["name"] = str(rule["name"])
        entry["hosts"] = _openshell_str_list(rule.get("hosts") or [])
        if rule.get("methods"):
            entry["methods"] = _openshell_str_list(rule["methods"])
        if rule.get("path_prefix"):
            entry["path_prefix"] = str(rule["path_prefix"])
        entry["action"] = str(rule.get("action") or "")
        out.append(entry)
    return out


def _merge_enterprise_openshell(raw: Any) -> EnterpriseOpenShellConfig:
    """Parse ``enterprise.sandbox.openshell`` from the ``enterprise:`` mapping in
    the config_version 10 shape (load only; Go validates it)."""
    section = _openshell_mapping(_openshell_mapping(_openshell_mapping(raw).get("sandbox")).get("openshell"))
    return EnterpriseOpenShellConfig(driver=_openshell_str(section.get("driver")))


def _merge_enterprise_cowork_vm_sensor(raw: Any) -> EnterpriseCoworkVMSensorConfig:
    section = _openshell_mapping(_openshell_mapping(raw).get("cowork_vm_sensor"))
    return EnterpriseCoworkVMSensorConfig(
        mode=_openshell_str(section.get("mode"), "off"),
        tenant=_openshell_str(section.get("tenant")),
        device=_openshell_str(section.get("device")),
        collector=_openshell_str(section.get("collector")),
        vendor=_openshell_str(section.get("vendor")),
        source_dir=_openshell_str(section.get("source_dir")),
        package_sha256=_openshell_str(section.get("package_sha256")),
        signature_sha256=_openshell_str(section.get("signature_sha256")),
    )


# Mirrors config.CoworkDerivedDeviceMaxLen.
_COWORK_DERIVED_DEVICE_MAX_LEN = 64


def _validate_enterprise_cowork_vm_sensor(raw: Mapping[str, Any]) -> None:
    """Value-only mirror; the Go lifecycle owns all paths and delivery."""
    enterprise = raw.get("enterprise")
    if not isinstance(enterprise, Mapping) or "cowork_vm_sensor" not in enterprise:
        return
    prefix = "enterprise.cowork_vm_sensor"
    if raw.get("deployment_mode") != "managed_enterprise" or enterprise.get("profile") != "standalone":
        raise ValueError(f"{prefix} requires deployment_mode managed_enterprise and enterprise.profile standalone")
    section = enterprise["cowork_vm_sensor"]
    if not isinstance(section, Mapping):
        raise ValueError(f"{prefix} must be an object")
    fields = {"mode", "tenant", "device", "collector", "vendor", "source_dir", "package_sha256", "signature_sha256"}
    if set(section) - fields:
        raise ValueError(f"{prefix} contains an unknown setting")
    if any(not isinstance(value, str) for value in section.values()):
        raise ValueError(f"{prefix} values must be strings")
    mode = section.get("mode", "off")
    if mode not in {"off", "on"}:
        raise ValueError(f"{prefix}.mode must be off or on")
    patterns = {
        "tenant": (r"[A-Za-z0-9][A-Za-z0-9._-]*", 128),
        "device": (r"[A-Za-z0-9][A-Za-z0-9._-]*", 128),
        "collector": (r"[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?:[0-9]{1,5}", 200),
        "vendor": (r"[a-z][a-z0-9_-]*", 64),
        "package_sha256": (r"[0-9a-f]{64}", 64),
        "signature_sha256": (r"[0-9a-f]{64}", 64),
    }
    for key, (pattern, limit) in patterns.items():
        if key in section and (len(section[key]) > limit or re.fullmatch(pattern, section[key]) is None):
            raise ValueError(f"{prefix}.{key} is invalid")
    if "source_dir" in section and len(section["source_dir"]) > 4096:
        raise ValueError(f"{prefix}.source_dir is too long")
    if mode != "on":
        return
    # device is optional: unset, each host derives its own (macOS
    # IOPlatformUUID, Windows MachineGuid; config.NormalizeCoworkDeviceID).
    required = {"tenant", "collector", "vendor", "source_dir", "package_sha256"}
    if required - section.keys():
        raise ValueError(f"{prefix} requires tenant, collector, vendor, source_dir and package_sha256 while on")
    source = section["source_dir"]
    if source.startswith("/"):
        absolute = source == "/" or all(part not in {"", ".", ".."} for part in source[1:].split("/"))
    else:
        absolute = bool(re.match(r"^[A-Za-z]:\\", source)) and not any(char in source[3:] for char in "/<>|?*:")
        if absolute and len(source) > 3:
            absolute = all(
                part not in {"", ".", ".."} and part.rstrip(". ") == part for part in source[3:].split("\\")
            )
    if not absolute or source.strip() != source or any(char in source for char in '\x00\r\n"\t'):
        raise ValueError(f"{prefix}.source_dir must be an absolute administrator-staged directory")
    if not 1 <= int(section["collector"].rsplit(":", 1)[1]) <= 65535:
        raise ValueError(f"{prefix}.collector port must be 1..65535")
    # An unset device reserves the longest derived ID (CoworkDerivedDeviceMaxLen).
    device = section.get("device") or "d" * _COWORK_DERIVED_DEVICE_MAX_LEN
    arguments = f"tenant={section['tenant']},device={device},collector={section['collector']}"
    if len(arguments) > 256:
        raise ValueError(f"{prefix} arguments must match Anthropic's 1..256-byte ASCII format")


def _serialize_sandbox(d: dict[str, Any]) -> None:
    """Restore YAML key names the dataclass cannot spell (``mcp.import``)."""
    sandbox = d.get("sandbox")
    if not isinstance(sandbox, dict):
        return
    # An untouched Box dataclass must not add a v10-only block to a v9
    # save. Explicit Box values remain and the version-aware writer refuses
    # them until config migrate has run.
    _prune_v9_block(sandbox, "box", drop_false=True)
    mcp = sandbox.get("mcp")
    if isinstance(mcp, dict) and "import_" in mcp:
        mcp["import"] = mcp.pop("import_")
    admin = sandbox.get("admin")
    if isinstance(admin, dict):
        _strip_empty_keys(admin, _OPENSHELL_ADMIN_FLOOR_KEYS)


def _merge_gateway_watcher(raw: dict[str, Any] | None) -> GatewayWatcherConfig:
    if not raw:
        return GatewayWatcherConfig()
    skill_raw = raw.get("skill", {})
    plugin_raw = raw.get("plugin", {})
    mcp_raw = raw.get("mcp") or {}
    return GatewayWatcherConfig(
        enabled=raw.get("enabled", True),
        skill=GatewayWatcherSkillConfig(
            enabled=skill_raw.get("enabled", True),
            take_action=skill_raw.get("take_action", True),
            dirs=skill_raw.get("dirs", []),
        ),
        plugin=GatewayWatcherPluginConfig(
            enabled=plugin_raw.get("enabled", True),
            take_action=plugin_raw.get("take_action", True),
            dirs=plugin_raw.get("dirs", []),
        ),
        mcp=GatewayWatcherMCPConfig(
            take_action=mcp_raw.get("take_action", True),
        ),
    )


def _merge_gateway_watchdog(raw: dict[str, Any] | None) -> GatewayWatchdogConfig:
    if not raw:
        return GatewayWatchdogConfig()
    return GatewayWatchdogConfig(
        enabled=_coerce_bool(raw.get("enabled", True), default=True),
        interval=raw.get("interval", 30),
        debounce=raw.get("debounce", 2),
    )


def _merge_gateway_config_reload(raw: dict[str, Any] | None) -> GatewayConfigReloadConfig:
    if not raw:
        return GatewayConfigReloadConfig()
    return GatewayConfigReloadConfig(mode=_normalize_gateway_config_reload_mode(raw.get("mode")))


def _normalize_gateway_config_reload_mode(value: Any) -> str:
    mode = str(value or "hot").strip().lower()
    if mode not in {"hot", "restart"}:
        raise ValueError("gateway.config_reload.mode must be 'hot' or 'restart'")
    return mode


def _apply_instance_overlay(out: LLMConfig, data_dir: str, providers: list[dict[str, Any]] | None = None) -> None:
    """Fold a custom-provider instance entry into a resolved LLMConfig.

    ``providers`` are the entries config.yaml ``llm_providers`` declares
    (``derived_providers.configured_providers``); without them the overlay
    at ``<data_dir>/custom-providers.json`` is read. Merges the
    matching instance's defaults UNDER ``out``. Only blanks are
    filled; explicit role-level values always win. Silent no-op when
    the overlay file is missing, malformed, or has no matching
    instance — the resolver's job is to be tolerant, not to validate
    overlay shape; ``defenseclaw doctor`` is responsible for surfacing
    overlay typos.

    Recognised overlay fields per provider entry (additive to the
    pre-existing ``name``/``domains``/``env_keys``/``profile_id``
    shape consumed by the Go-side overlay merger — every field
    below is optional):

    * ``base_provider_type`` — the upstream provider family
      (``openai``/``bedrock``/``azure``/``vertex``/``ollama`` ...)
    * ``base_url``           — the on-prem / proxy endpoint URL
    * ``available_models``   — strings the wizard offers in the
      model picker for this instance
    * ``request_path_overrides`` — per-route URL path overrides
    * ``allowed_requests``   — allow-list of request types
    * ``tls``                — TLS sub-block (ca_cert_pem, insecure_skip_verify)
    * ``bedrock``/``vertex``/``azure`` — provider-typed sub-blocks
    """
    if not out.instance_name:
        return
    if providers is None:
        # No config at hand: the overlay file at <data_dir>.
        if not data_dir:
            return
        try:
            import json as _json

            with open(os.path.join(data_dir, "custom-providers.json"), encoding="utf-8") as f:
                data = _json.load(f)
        except (OSError, ValueError):
            return
        if not isinstance(data, dict):
            return
        providers = data.get("providers") or []
        if not isinstance(providers, list):
            return
    target_name = out.instance_name.strip().lower()
    entry: dict[str, Any] | None = None
    for p in providers:
        if isinstance(p, dict) and str(p.get("name", "")).strip().lower() == target_name:
            entry = p
            break
    if entry is None:
        return
    # provider "custom" is what ``setup llm --provider custom --instance-name``
    # saves: the bound instance's base_provider_type is the family (GAP-2393).
    if not out.provider or out.provider.strip().lower() == "custom":
        bp = entry.get("base_provider_type") or entry.get("provider") or ""
        if isinstance(bp, str) and bp:
            out.provider = bp.strip().lower()
    if not out.base_url:
        bu = entry.get("base_url") or ""
        if isinstance(bu, str) and bu:
            out.base_url = bu
    if not out.api_key_env:
        env_keys = entry.get("env_keys") or []
        if isinstance(env_keys, list) and env_keys:
            first = str(env_keys[0]).strip()
            if first:
                out.api_key_env = first
    if out.tls is None:
        out.tls = _merge_tls(entry.get("tls"))
    if out.bedrock is None:
        out.bedrock = _merge_bedrock(entry.get("bedrock"))
    if out.vertex is None:
        out.vertex = _merge_vertex(entry.get("vertex"))
    if out.azure is None:
        out.azure = _merge_azure(entry.get("azure"))


def _load_dotenv_into_os(data_dir: str) -> None:
    """Load KEY=VALUE pairs from ~/.defenseclaw/.env into os.environ.

    Variables the shell exported are never overwritten.  This ensures
    secrets stored by ``defenseclaw setup`` are available to the Python CLI
    even when not exported in the user's shell profile.  A value an earlier
    load copied from this file is refreshed, so a long-lived process (the
    TUI) picks up a rotated gateway token instead of keeping the one it read
    at launch (GAP-2547).
    """
    env_path = os.path.join(data_dir, ".env")
    credential_provenance.begin_dotenv_load(data_dir, env_path)
    seen_keys: set[str] = set()
    managed_host: bool | None = None
    try:
        body = read_regular_file_no_follow(env_path, max_bytes=MAX_DOTENV_BYTES)
        for raw_line in body.splitlines():
            line = raw_line.strip()
            if not line or line.startswith(b"#"):
                continue
            raw_key, separator, raw_value = line.partition(b"=")
            if not separator:
                continue
            try:
                key = raw_key.strip().decode("ascii")
                value = raw_value.strip().decode("utf-8")
            except UnicodeError:
                # Match the Go daemon's line-oriented parser: one malformed
                # unrelated entry must not hide a later valid credential.
                continue
            if not dotenv_key_is_valid(key) or "\x00" in value:
                _log.warning("config: ignored malformed dotenv entry from %s", env_path)
                continue
            if dotenv_key_is_process_control(key):
                # Said on every command, with no fix, it was noise; doctor and
                # the upgrade's migration name it with the replacement (GAP-0387).
                _log.debug("config: ignored process-control key %s from %s", key, env_path)
                continue
            # A managed standalone host skips what the registry ignores there.
            if envvars.managed_policy(key) == envvars.MANAGED_IGNORE:
                if managed_host is None:
                    managed_host = envvars.managed_standalone()
                if managed_host:
                    continue
            if len(value) >= 2 and value[0] == value[-1] and value[0] in ('"', "'"):
                value = value[1:-1]
            if key and key not in seen_keys:
                seen_keys.add(key)
                current = os.environ.get(key)
                injected = current is None or credential_provenance.holds_injected_value(data_dir, key, current)
                if injected:
                    os.environ[key] = value
                credential_provenance.note_dotenv_candidate(
                    data_dir,
                    key,
                    value,
                    injected=injected,
                )
    except FileNotFoundError:
        pass
    except OSError as exc:
        _log.warning("config: ignoring unreadable or unsafe dotenv %s: %s", env_path, exc)


def ignored_dotenv_control_keys(data_dir: str) -> list[str]:
    """Each process-control key the data dir's .env sets, with what replaces it.

    A .env never sets one of those (dotenv_key_is_process_control): a 0.8.x
    workaround such as DEFENSECLAW_FAIL_MODE=open there is ignored, and
    fail-open hooks became fail-closed without a word (GAP-0387).
    """
    try:
        body = read_regular_file_no_follow(os.path.join(data_dir, ".env"), max_bytes=MAX_DOTENV_BYTES)
    except OSError:
        return []
    found: dict[str, str] = {}
    for raw_line in body.splitlines():
        raw_key, separator, raw_value = raw_line.strip().partition(b"=")
        try:
            key = raw_key.strip().decode("ascii")
            value = raw_value.strip().decode("utf-8").strip("\"'").strip().lower()
        except UnicodeError:
            continue
        if not separator or not dotenv_key_is_valid(key) or not dotenv_key_is_process_control(key) or key in found:
            continue
        if key.upper() == "DEFENSECLAW_FAIL_MODE" and value in ("open", "closed"):
            found[key] = f"set it in config.yaml instead: defenseclaw guardrail fail-mode {value}"
        elif key.upper() == "DEFENSECLAW_ALLOW_HOOK_CONTRACT_DRIFT":
            found[key] = (
                "to accept a newer agent, export it for one restart instead: "
                "DEFENSECLAW_ALLOW_HOOK_CONTRACT_DRIFT=1 defenseclaw-gateway restart"
            )
        else:
            found[key] = "export it in the shell of the command that needs it instead"
    return [f"{key} ({fix})" for key, fix in found.items()]


def _warn_plaintext_secrets(cfg: Config) -> None:
    """Emit deprecation warnings for plain-text secrets in config.yaml."""

    def _warn(section: str, field: str, env_default: str) -> None:
        _log.warning(
            "%s.%s contains a plain-text secret in config.yaml — "
            "migrate it to ~/.defenseclaw/.env as %s and set %s.%s_env=%s instead",
            section,
            field,
            env_default,
            section,
            field,
            env_default,
        )

    if cfg.llm.api_key:
        _warn("llm", "api_key", "DEFENSECLAW_LLM_KEY")
    if cfg.inspect_llm.api_key:
        _warn("inspect_llm", "api_key", "LLM_API_KEY")
    if cfg.cisco_ai_defense.api_key:
        _warn("cisco_ai_defense", "api_key", "CISCO_AI_DEFENSE_API_KEY")
    if cfg.scanners.skill_scanner.virustotal_api_key:
        _warn("scanners.skill_scanner", "virustotal_api_key", "VIRUSTOTAL_API_KEY")


#: The Linux and macOS managed standalone layouts: config path -> the
#: root-owned vendor policy folder an omitted policy_dir resolves to there,
#: as in Go (managed.StandaloneLayoutFor, applyRuntimeV8DataDirDefaults).
_STANDALONE_VENDOR_POLICY_DIRS = {
    "/etc/defenseclaw/config.yaml": "/opt/defenseclaw/share/policies",
    "/opt/cisco/defenseclaw/etc/config.yaml": "/opt/cisco/defenseclaw/share/policies",
}


def _default_policy_dir(cfg_file: str, data_dir: str) -> str:
    """policy_dir when the config omits it: ``<data_dir>/policies``, or the
    vendor policy folder the gateway loads on a managed standalone layout."""
    import posixpath

    vendor = _STANDALONE_VENDOR_POLICY_DIRS.get(posixpath.normpath(cfg_file)) if cfg_file.startswith("/") else None
    if vendor:
        from defenseclaw.config_writer import standalone_managed

        try:
            with open(cfg_file, "rb") as handle:
                raw = handle.read(4 * 1024 * 1024)
        except OSError:
            raw = b""
        if standalone_managed(raw):
            return vendor
    return os.path.join(data_dir, "policies")


# until 1.1: OpenHands and OmniGent were removed in 1.0.4 (#1182). Older
# 0.8.x and 1.0.x files can still name them in connector fields.
_RETIRED_CONNECTOR_NAMES = frozenset({"openhands", "omnigent", "open-hands", "open_hands"})


def _is_retired_connector_name(name: Any) -> bool:
    return isinstance(name, str) and name.strip().lower() in _RETIRED_CONNECTOR_NAMES


# Set once _drop_retired_connector_settings has warned in this process.
_retired_settings_warned = threading.Event()


def _drop_retired_connector_settings(
    raw: dict[str, Any], source: str | os.PathLike[str] | None = None, *, emit_warning: bool = True
) -> None:
    """Until 1.1, accept old rosters and discard removed connector settings.

    Only connector fields are touched (mirrors ``dropRetiredConnectorSettings``
    and ``migrateObservabilityV8LegacyConnectors`` in Go): a skill, MCP server
    or route that happens to share a removed connector's name is kept. A list
    that named only removed connectors must not widen into "every connector"
    when it empties, so its owner is disabled or dropped instead.
    """

    changed = False

    def child(parent: Any, key: str) -> Any:
        return parent.get(key) if isinstance(parent, dict) else None

    def drop_keys(mapping: Any) -> None:
        nonlocal changed
        if not isinstance(mapping, dict):
            return
        for key in [key for key in mapping if _is_retired_connector_name(key)]:
            del mapping[key]
            changed = True

    def drop_names(parent: Any, key: str, *, omit_empty: bool = False) -> bool:
        """Strip removed names from parent[key]; True when only removed names were listed.

        omit_empty removes a key left empty, for the sandbox lists that refuse
        an empty list (an absent key means no constraint, so the caller keeps
        the section restrictive where that would widen it).
        """
        nonlocal changed
        names = child(parent, key)
        if not isinstance(names, list) or not names:
            return False
        kept = [name for name in names if not _is_retired_connector_name(name)]
        if len(kept) == len(names):
            return False
        if kept or not omit_empty:
            parent[key] = kept
        else:
            del parent[key]
        changed = True
        return not kept

    guardrail = child(raw, "guardrail")
    application = child(raw, "application_protection")
    observability = child(raw, "observability")
    sandbox = child(raw, sandbox_keys.sandbox_section_key(raw))
    admin = child(sandbox, "admin")

    for mapping in (
        child(guardrail, "connectors"),
        child(child(raw, "asset_policy"), "connectors"),
        child(application, "connectors"),
        child(observability, "connectors"),
        child(raw, "connector_hooks"),
        child(child(child(raw, "enterprise"), "machine_policy"), "connectors"),
    ):
        drop_keys(mapping)

    drop_names(child(guardrail, "judge"), "hook_connectors")
    drop_names(application, "exclude_connectors")
    if drop_names(application, "include_connectors"):
        application["enabled"] = False
    if drop_names(sandbox, "harnesses"):
        sandbox["enabled"] = False
    drop_names(admin, "required_for", omit_empty=True)
    if drop_names(admin, "allowed_harnesses", omit_empty=True):
        admin["allowed"] = False

    profiles = child(guardrail, "profiles")
    if isinstance(profiles, dict):
        for profile in profiles.values():
            drop_keys(child(profile, "connectors"))
            sandbox = child(profile, "sandbox")
            drop_names(sandbox, "required_for", omit_empty=True)
            if drop_names(sandbox, "allowed_harnesses", omit_empty=True):
                sandbox["allowed"] = False

    assignments = child(guardrail, "profile_assignments")
    if isinstance(assignments, list):
        # An assignment for only removed connectors would match every
        # connector once its list empties, so it goes.
        assignments[:] = [
            assignment for assignment in assignments if not drop_names(child(assignment, "match"), "connectors")
        ]

    destinations = child(observability, "destinations")
    if isinstance(destinations, list):
        kept_destinations = []
        for destination in destinations:
            routes = child(destination, "routes")
            if isinstance(routes, list) and routes:
                # A route for only removed connectors would select every
                # connector (and fails the v8 schema's minItems) once emptied.
                routes[:] = [route for route in routes if not drop_names(child(route, "selector"), "connectors")]
                if not routes:
                    # Every route was for removed connectors: empty routes are
                    # refused and no routes would send every signal, so the
                    # destination goes (as in Go).
                    continue
            kept_destinations.append(destination)
        destinations[:] = kept_destinations

    if isinstance(guardrail, dict) and _is_retired_connector_name(guardrail.get("connector")):
        remaining = guardrail.get("connectors")
        guardrail["connector"] = sorted(remaining)[0] if isinstance(remaining, dict) and remaining else ""
        changed = True
    claw = child(raw, "claw")
    if isinstance(claw, dict) and _is_retired_connector_name(claw.get("mode")):
        claw["mode"] = ""
        changed = True
    if changed and emit_warning and not _retired_settings_warned.is_set():
        # Once per process, through this module's logger: the root logger's
        # implicit basicConfig printed a raw "WARNING:root:" line into the
        # installer's output, and that line repeated the installers' one
        # removal notice (GAP-2043). It names the file, which is what to fix.
        _retired_settings_warned.set()
        _log.warning(
            "%s still names OpenHands/OmniGent, which DefenseClaw no longer supports; "
            "they are ignored. Delete them from that file.",
            os.fspath(source) if source else "config.yaml",
        )


def load(
    *,
    data_dir: str | os.PathLike[str] | None = None,
    without_guardrail_profiles: bool = False,
    parsed_source: dict[str, Any] | None = None,
) -> Config:
    """Load config from the active config path, applying defaults.

    ``data_dir`` scopes transactional reloads (notably upgrades) to the
    installation that is actually being mutated.  ``DEFENSECLAW_CONFIG``
    remains authoritative when set, including for a scoped load.

    ``without_guardrail_profiles`` leaves guardrail.profiles,
    profile_assignments and default_profile out: a read-only view for a
    command that reads a key outside them. Building and validating 1,000
    profiles doubled ``config get`` (GAP-0276). Never save such a view.
    ``parsed_source`` is config.yaml as the caller already parsed it (the v8
    source loader), so the file is not parsed again; load may change it.
    """
    data_dir = str(Path(data_dir) if data_dir is not None else default_data_path())
    _load_dotenv_into_os(data_dir)
    cfg_file = str(config_path_for_data_dir(data_dir))

    raw: dict[str, Any] = {}
    loaded_text: str | None = None
    try:
        if parsed_source is not None:
            raw = parsed_source
        else:
            loaded_text = read_config_text(cfg_file)
            raw = parse_config_yaml(loaded_text) or {}
    except (FileNotFoundError, NotADirectoryError):
        pass
    except OSError as exc:
        # An unreadable file (root-owned after a sudo run) is not a missing
        # one: never judge the install against built-in defaults (GAP-0398).
        raise ConfigVersionError(_unreadable_config_message(cfg_file, exc)) from exc
    if parsed_source is not None:
        from defenseclaw.observability.v8_config import reject_sandbox_version_shape

        reject_sandbox_version_shape(raw, cfg_file)
    _warn_untrusted_managed_config(cfg_file, raw)
    # Move the retired Desktop connector ID to devin before any connector key
    # is normalized or checked for duplicates. The Go loader applies the same
    # rule; `defenseclaw migrate` persists it (see migrations.py).
    legacy_connector.migrate_raw_config(raw, cfg_file)
    _drop_retired_connector_settings(raw, cfg_file)
    _validate_enterprise_cowork_vm_sensor(raw)
    if without_guardrail_profiles:
        raw = _without_guardrail_profiles(raw)

    scanners_raw = raw.get("scanners", {})
    ss_raw = scanners_raw.get("skill_scanner", {})
    gw_raw = raw.get("gateway", {})
    source_config_version = _exact_config_version(raw.get("config_version"))
    # The sandbox blocks in the config_version 10 shape, whatever version the
    # file is (Go MapLegacySandboxSource); raw itself keeps the file's shape.
    sandbox_raw = sandbox_keys.sandbox_view(raw)
    # config.yaml stays in the install home; the stores and folders the file
    # leaves out are under the data_dir it names, as the gateway resolves them
    # (GAP-2126: the CLI seeded and read <home>/policies after config set
    # data_dir while the gateway read <data_dir>/policies).
    data_dir = _configured_data_dir(raw, data_dir)
    audit_db = _audit_database_path(raw, data_dir)

    cfg = Config(
        data_dir=raw.get("data_dir", data_dir),
        llm=_merge_llm(raw.get("llm")),
        default_llm_api_key_env=raw.get("default_llm_api_key_env", ""),
        default_llm_model=raw.get("default_llm_model", ""),
        audit_db=audit_db,
        quarantine_dir=raw.get("quarantine_dir", os.path.join(data_dir, "quarantine")),
        plugin_dir=raw.get("plugin_dir", os.path.join(data_dir, "plugins")),
        policy_dir=raw["policy_dir"] if "policy_dir" in raw else _default_policy_dir(cfg_file, data_dir),
        environment=raw.get("environment", detect_environment()),
        tenant_id=raw.get("tenant_id", ""),
        workspace_id=raw.get("workspace_id", ""),
        deployment_mode=_validate_deployment_mode(raw.get("deployment_mode", "")),
        discovery_source=raw.get("discovery_source", ""),
        claw=ClawConfig(
            mode=raw.get("claw", {}).get("mode", "openclaw"),
            home_dir=raw.get("claw", {}).get("home_dir", "~/.openclaw"),
            config_file=raw.get("claw", {}).get("config_file", "~/.openclaw/openclaw.json"),
            workspace_dir=raw.get("claw", {}).get("workspace_dir", ""),
        ),
        acp=_merge_acp(raw.get("acp")),
        inspect_llm=_merge_inspect_llm(raw.get("inspect_llm")),
        cisco_ai_defense=_merge_cisco_ai_defense(raw.get("cisco_ai_defense")),
        scanners=ScannersConfig(
            skill_scanner=SkillScannerConfig(
                use_llm=ss_raw.get("use_llm", source_config_version != FIRST_CURRENT_CONFIG_VERSION),
                use_behavioral=ss_raw.get("use_behavioral", False),
                enable_meta=ss_raw.get("enable_meta", False),
                use_trigger=ss_raw.get("use_trigger", False),
                llm_consensus_runs=ss_raw.get("llm_consensus_runs", 0),
                policy=ss_raw.get(
                    "policy",
                    "permissive" if source_config_version == FIRST_CURRENT_CONFIG_VERSION else "quiet",
                ),
                lenient=ss_raw.get("lenient", True),
                llm=_merge_llm(ss_raw.get("llm")),
                virustotal_api_key=ss_raw.get("virustotal_api_key", "")
                if source_config_version == FIRST_CURRENT_CONFIG_VERSION else "",
                policy_file=_merge_asset_file_ref(ss_raw.get("policy_file")),
                judge_source=str(ss_raw.get("judge_source", "") or ""),
                fail_on_severity=str(ss_raw.get("fail_on_severity", "") or ""),
                review_queue_min=str(ss_raw.get("review_queue_min", "") or ""),
                analyzers=_merge_skill_scanner_analyzers(ss_raw),
                timeouts=_merge_skill_scanner_timeouts(ss_raw.get("timeouts")),
            ),
            mcp_scanner=_merge_mcp_scanner(scanners_raw.get("mcp_scanner")),
            plugin_llm=_merge_llm(scanners_raw.get("plugin_llm")),
            codeguard=scanners_raw.get("codeguard", os.path.join(data_dir, "codeguard-rules")),
        ),
        sandbox=_merge_sandbox(sandbox_raw.get("sandbox"), data_dir),
        watch=WatchConfig(
            debounce_ms=raw.get("watch", {}).get("debounce_ms", 500),
            auto_block=raw.get("watch", {}).get("auto_block", True),
            rescan_enabled=raw.get("watch", {}).get("rescan_enabled", True),
            rescan_interval_min=raw.get("watch", {}).get("rescan_interval_min", 60),
        ),
        firewall=FirewallConfig(
            config_file=raw.get("firewall", {}).get("config_file", os.path.join(data_dir, "firewall.yaml")),
            rules_file=raw.get("firewall", {}).get("rules_file", os.path.join(data_dir, "firewall.pf.conf")),
            anchor_name=raw.get("firewall", {}).get("anchor_name", "com.defenseclaw"),
        ),
        guardrail=_merge_guardrail(raw.get("guardrail"), data_dir),
        gateway=GatewayConfig(
            host=gw_raw.get("host", "127.0.0.1"),
            port=gw_raw.get("port", 18789),
            fleet_mode=gw_raw.get("fleet_mode", ""),
            api_bind=gw_raw.get("api_bind", ""),
            token=gw_raw.get("token", ""),
            token_env=gw_raw.get("token_env", ""),
            device_key_file=gw_raw.get("device_key_file", os.path.join(data_dir, "device.key")),
            auto_approve_safe=gw_raw.get("auto_approve_safe", False),
            reconnect_ms=gw_raw.get("reconnect_ms", 800),
            max_reconnect_ms=gw_raw.get("max_reconnect_ms", 15000),
            approval_timeout_s=gw_raw.get("approval_timeout_s", 30),
            api_port=gw_raw.get("api_port", 18970),
            config_reload=_merge_gateway_config_reload(gw_raw.get("config_reload")),
            watcher=_merge_gateway_watcher(gw_raw.get("watcher")),
            watchdog=_merge_gateway_watchdog(gw_raw.get("watchdog")),
        ),
        asset_policy=_merge_asset_policy(raw.get("asset_policy")),
        registries=_merge_registries(raw.get("registries")),
        webhooks=_merge_webhooks(raw.get("webhooks")),
        observability=_merge_observability(raw.get("observability")),
        ai_discovery=_merge_ai_discovery(raw.get("ai_discovery")),
        application_protection=_merge_application_protection(raw.get("application_protection")),
        emergency_stop=_merge_emergency_stop(raw.get("emergency_stop")),
        notifications=_merge_notifications(raw.get("notifications")),
        routing=_merge_routing(raw.get("routing")),
        substrate=_merge_substrate(raw.get("substrate")),
        fleet=_merge_fleet(raw.get("fleet")),
        admission=_merge_admission(raw.get("admission")),
        llm_providers=_merge_llm_providers(raw.get("llm_providers")),
        update=_merge_update(raw.get("update")),
        decision_model=_merge_decision_model(raw.get("decision_model")),
        enterprise_openshell=_merge_enterprise_openshell(sandbox_raw.get("enterprise")),
        enterprise_cowork_vm_sensor=_merge_enterprise_cowork_vm_sensor(raw.get("enterprise")),
        enterprise_profile=str((raw.get("enterprise") or {}).get("profile") or "")
        if isinstance(raw.get("enterprise"), dict)
        else "",
    )
    if not os.path.isabs(cfg.gateway.device_key_file):
        resolved_device_key = _resolve_relative_gateway_device_key_file(
            cfg.gateway.device_key_file,
            cfg.data_dir,
        )
        if resolved_device_key is not None:
            cfg.gateway.device_key_file = resolved_device_key
    cfg._loaded_authoritative_dicts = _snapshot_authoritative_dicts(raw)
    cfg._loaded_owned_nested_values = _snapshot_owned_nested_values(raw)
    cfg._source_config_version = source_config_version
    cfg._loaded_generation = _generation_of_loaded_text(cfg_file, loaded_text)
    _apply_secure_client_hook_fail_default(cfg, raw)
    # A relative guardrail.custom_packs path is read against the directory of the
    # config file as loaded; hold that absolute base so a later chdir, or a copy
    # of this config, never moves the pack (Go GuardrailConfig customPackBase).
    try:
        object.__setattr__(cfg.guardrail, "_custom_pack_base", os.path.dirname(os.path.abspath(cfg_file)))
    except (AttributeError, TypeError):  # a test double without attributes
        pass
    _mark_openclaw_not_installed(cfg)
    _migrate_llm_fields(cfg)
    _warn_plaintext_secrets(cfg)
    # Fail loud on invalid guardrail value invariants, mirroring the Go
    # gateway's Load() which rejects the same shapes. Value-only check —
    # no registry access (see GuardrailConfig.validate).
    cfg.guardrail.validate()
    validate_guardrail_profiles(cfg.guardrail)
    validate_profile_selection(cfg.guardrail)
    validate_sandbox_floors(raw)
    # Same value-only guard for the per-connector asset_policy overrides
    # (OTHER-7) — empty/duplicate connector names + bad scalar enums. The
    # global asset_policy fields are intentionally not re-validated here.
    cfg.asset_policy.validate()
    # Same value-only guard for per-connector observability overrides (D5b):
    # empty / alias-duplicate connector names. The sink/webhook payloads are
    # validated by their respective writers at write time.
    cfg.observability.validate()
    cfg.application_protection.validate()
    cfg.emergency_stop.validate()
    if (
        "emergency_stop" in raw
        and (
            _is_managed_enterprise_mode(cfg.deployment_mode)
            or _is_managed_enterprise_mode(os.environ.get(DEPLOYMENT_MODE_ENV))
        )
        and not cfg.managed_outside_secure_client()
    ):
        raise ValueError("emergency_stop is not supported with the Secure Client integration")
    if is_current_schema(source_config_version):
        cfg._loaded_v8_modeled_snapshot = copy.deepcopy(_config_to_dict(cfg))
    return cfg


def _generation_of_loaded_text(cfg_file: str, text: str | None) -> int:
    """config_generation of the config.yaml text load() read: the one
    config.generation.json records when it records these bytes, -1 when a
    writer changed the file since, nothing recorded it, or the record is
    malformed (``"generation": null`` must not stop config.yaml loading)."""
    if text is None:
        return -1
    from defenseclaw import config_writer

    try:
        state = config_writer.read_generation_state(cfg_file)
    except (OSError, ValueError, TypeError, OverflowError):
        return -1
    recorded = state.config_sha256.strip().lower().removeprefix("sha256:")
    return state.generation if recorded == hashlib.sha256(text.encode("utf-8")).hexdigest() else -1


_GUARDRAIL_PROFILE_KEYS = ("profiles", "profile_assignments", "default_profile", "profile_selection")


def _without_guardrail_profiles(raw: dict[str, Any]) -> dict[str, Any]:
    """raw without the guardrail profile keys (a shallow copy when it has any)."""
    guardrail = raw.get("guardrail")
    if not isinstance(guardrail, dict) or not any(key in guardrail for key in _GUARDRAIL_PROFILE_KEYS):
        return raw
    trimmed = {key: value for key, value in guardrail.items() if key not in _GUARDRAIL_PROFILE_KEYS}
    return {**raw, "guardrail": trimmed}


def _exact_config_version(value: Any) -> int:
    if isinstance(value, bool):
        return 0
    if isinstance(value, int):
        return value
    if isinstance(value, str) and value.strip().isdigit():
        return int(value.strip())
    return 0


def _configured_data_dir(raw: dict[str, Any], home: str) -> str:
    """The data_dir config.yaml sets (``~/`` expanded, made absolute like the
    Go compiler), else ``home``: the folder the omitted paths are under."""
    configured = raw.get("data_dir")
    if not isinstance(configured, str) or not configured.strip():
        return home
    return os.path.abspath(os.path.normpath(_expand_store_home(configured.strip())))


def _audit_database_path(raw: dict[str, Any], data_dir: str) -> str:
    """Resolve Python readers/writers to the same local store as config v8.

    A leading ``~`` is the home folder and a relative path is under data_dir,
    as the Go compiler resolves it. ``~/x`` used to be joined to data_dir
    first, so it named ``<data_dir>/~/x`` (GAP-0005).
    """

    observability = raw.get("observability")
    local = observability.get("local") if isinstance(observability, dict) else None
    configured = local.get("path") if isinstance(local, dict) else None
    path = _expand_store_home(configured.strip()) if isinstance(configured, str) else ""
    if not path:
        path = os.path.join(data_dir, AUDIT_DB_NAME)
    elif not os.path.isabs(path):
        path = os.path.join(data_dir, path)
    return os.path.normpath(path)


def _expand_store_home(path: str) -> str:
    """Expand ``~`` and ``~/`` (``~\\`` on Windows) like the Go compiler; not ``~user``."""
    prefixes = ("~/", "~\\") if os.name == "nt" else ("~/",)
    if path == "~" or path.startswith(prefixes):
        return os.path.expanduser(path)
    return path


def _merge_ai_discovery(raw: dict[str, Any] | None) -> AIDiscoveryConfig:
    if not isinstance(raw, dict):
        return AIDiscoveryConfig(enabled=False)
    return AIDiscoveryConfig(
        # Go defaults ai_discovery.enabled to false (viper), so a block that
        # omits the key is disabled there too. Defaulting to true here made the
        # CLI report discovery as on while the gateway kept it off, and a later
        # save never wrote the flag because it already matched the loaded value.
        enabled=_coerce_bool(raw.get("enabled", False)),
        mode=str(raw.get("mode", "enhanced") or "enhanced"),
        scan_interval_min=int(raw.get("scan_interval_min", 5) or 5),
        process_interval_s=int(raw.get("process_interval_s", 60) or 60),
        scan_roots=list(raw.get("scan_roots", ["~"]) or ["~"]),
        signature_packs=list(raw.get("signature_packs", []) or []),
        signature_pack_digests={str(k): str(v) for k, v in (raw.get("signature_pack_digests") or {}).items()},
        allow_workspace_signatures=bool(raw.get("allow_workspace_signatures", False)),
        disabled_signature_ids=list(raw.get("disabled_signature_ids", []) or []),
        include_shell_history=bool(raw.get("include_shell_history", True)),
        include_package_manifests=bool(raw.get("include_package_manifests", True)),
        include_env_var_names=bool(raw.get("include_env_var_names", True)),
        include_network_domains=bool(raw.get("include_network_domains", True)),
        include_skill_content_hashes=_coerce_bool(raw.get("include_skill_content_hashes", True)),
        include_user_email=_coerce_bool(raw.get("include_user_email", False)),
        include_user_principal=_coerce_bool(raw.get("include_user_principal", False)),
        include_skill_manifests=_coerce_bool(raw.get("include_skill_manifests", False)),
        skill_scan=dict(raw["skill_scan"]) if isinstance(raw.get("skill_scan"), dict) else None,
        trusted_ad_child_domains=[str(v) for v in (raw.get("trusted_ad_child_domains", []) or [])],
        ide_inventory=_normalize_ide_inventory(raw.get("ide_inventory")),
        lookup_model_provenance_online=_coerce_bool(raw.get("lookup_model_provenance_online", False)),
        max_files_per_scan=int(raw.get("max_files_per_scan", 1000) or 1000),
        max_file_bytes=int(raw.get("max_file_bytes", 512 * 1024) or 512 * 1024),
        store_raw_local_paths=bool(raw.get("store_raw_local_paths", False)),
        confidence_policy_path=str(raw.get("confidence_policy_path", "") or ""),
        require_trusted_binary_paths=bool(raw.get("require_trusted_binary_paths", False)),
        trusted_binary_prefixes=[str(v) for v in (raw.get("trusted_binary_prefixes", []) or [])],
        runtime=_merge_ai_runtime(raw.get("runtime")),
    )


def _normalize_ide_inventory(value: Any) -> str:
    """Coerce ``ai_discovery.ide_inventory`` to all | ai_only | off (default all)."""
    scope = str(value or "").strip().lower()
    return scope if scope in {"ai_only", "off"} else "all"


def _merge_ai_runtime(raw: dict[str, Any] | None) -> AIRuntimeConfig:
    if not isinstance(raw, dict):
        return AIRuntimeConfig()
    correlate = raw.get("correlate")
    return AIRuntimeConfig(
        enabled=bool(raw.get("enabled", False)),
        poll_interval_s=int(raw.get("poll_interval_s", 0) or 0),
        min_risk_to_report=int(raw.get("min_risk_to_report", 0) or 0),
        planes=[str(v) for v in (raw.get("planes", []) or [])],
        enable_host_plane=bool(raw.get("enable_host_plane", False)),
        enable_file_drop_detection=_coerce_bool(raw.get("enable_file_drop_detection", False)),
        file_drop_roots=[str(v) for v in (raw.get("file_drop_roots", []) or [])],
        dns_capture=bool(raw.get("dns_capture", False)),
        chain_window_min=int(raw.get("chain_window_min", 0) or 0),
        sanctioned_endpoints=[str(v) for v in (raw.get("sanctioned_endpoints", []) or [])],
        correlate=None if correlate is None else _coerce_bool(correlate),
    )


def _merge_application_protection(raw: dict[str, Any] | None) -> ApplicationProtectionConfig:
    if not isinstance(raw, dict):
        return ApplicationProtectionConfig()
    min_confidence = _optional_float(raw.get("min_confidence"))
    guardrail = _merge_application_protection_guardrail(raw.get("guardrail"))
    if not guardrail.mode.strip():
        guardrail.mode = "observe"
    asset_policy = _merge_application_protection_asset_policy(raw.get("asset_policy"))
    if not asset_policy.mode.strip():
        asset_policy.mode = "observe"
    return ApplicationProtectionConfig(
        enabled=bool(raw.get("enabled", True)),
        min_confidence=0.80 if min_confidence is None else min_confidence,
        remove_when_gone=bool(raw.get("remove_when_gone", False)),
        gone_after_min=int(raw.get("gone_after_min", 60) or 0),
        include_connectors=[str(v) for v in (raw.get("include_connectors", []) or [])],
        exclude_connectors=[str(v) for v in (raw.get("exclude_connectors", []) or [])],
        guardrail=guardrail,
        asset_policy=asset_policy,
        connectors=_merge_application_protection_connectors(raw.get("connectors")),
    )


def _merge_application_protection_connectors(
    raw: Any,
) -> dict[str, ApplicationProtectionConnectorConfig]:
    if not isinstance(raw, dict) or not raw:
        return {}
    out: dict[str, ApplicationProtectionConnectorConfig] = {}
    for name, entry in raw.items():
        entry = entry if isinstance(entry, dict) else {}
        enabled_raw = entry.get("enabled")
        min_confidence = _optional_float(entry.get("min_confidence"))
        out[str(name)] = ApplicationProtectionConnectorConfig(
            enabled=enabled_raw if isinstance(enabled_raw, bool) else None,
            min_confidence=min_confidence,
            guardrail=_merge_application_protection_guardrail(entry.get("guardrail")),
            asset_policy=_merge_application_protection_asset_policy(entry.get("asset_policy")),
        )
    return out


def _optional_float(value: Any) -> float | None:
    if value is None:
        return None
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def _merge_application_protection_guardrail(raw: Any) -> PerConnectorGuardrailConfig:
    if not isinstance(raw, dict):
        return PerConnectorGuardrailConfig()
    hilt_entry = raw.get("hilt")
    enabled_raw = raw.get("enabled")
    return PerConnectorGuardrailConfig(
        mode=str(raw.get("mode", "") or ""),
        hilt=_merge_hilt(hilt_entry) if hilt_entry is not None else None,
        hook_fail_mode=str(raw.get("hook_fail_mode", "") or ""),
        block_message=str(raw.get("block_message", "") or ""),
        # The pack the gateway loads for connectors it protects automatically
        # (EffectiveRulePackRefForConnector); the CLI needs it to know which
        # scopes select a custom_packs pin.
        rule_pack=str(raw.get("rule_pack", "") or ""),
        enabled=enabled_raw if isinstance(enabled_raw, bool) else None,
        block_at=normalize_guardrail_level(raw.get("block_at")),
        alert_at=normalize_guardrail_level(raw.get("alert_at")),
    )


def _merge_application_protection_asset_policy(raw: Any) -> ApplicationProtectionAssetPolicyConfig:
    if not isinstance(raw, dict):
        return ApplicationProtectionAssetPolicyConfig()
    return ApplicationProtectionAssetPolicyConfig(
        mode=str(raw.get("mode", "") or ""),
    )


def _merge_notifications(raw: dict[str, Any] | None) -> NotificationsConfig:
    """Build a :class:`NotificationsConfig` from the YAML ``notifications:`` block.

    Defaults are platform-conditional for the master switch (true on
    macOS and Windows, false elsewhere — see :func:`_default_notifications_enabled`)
    and on for every category and source so that once an operator
    opts in via ``defenseclaw setup notifications`` they immediately
    see every block surface; tuning down is then a matter of
    flipping the explicit per-category / per-source keys.

    Throttle defaults (``dedup_window=30s``, ``max_per_minute=12``)
    mirror :data:`NotificationsDefaultDedupWindow` /
    :data:`NotificationsDefaultMaxPerMinute` in the Go config so a
    YAML file written from either end loads identically on the
    other.
    """
    defaults = NotificationsConfig()
    if not isinstance(raw, dict):
        return defaults

    sources_raw = raw.get("sources")
    if isinstance(sources_raw, dict):
        sources = NotificationSourceFilter(
            hook=bool(sources_raw.get("hook", defaults.sources.hook)),
            guardrail=bool(sources_raw.get("guardrail", defaults.sources.guardrail)),
            asset_policy=bool(
                sources_raw.get("asset_policy", defaults.sources.asset_policy),
            ),
        )
    else:
        sources = NotificationSourceFilter()

    dedup_raw = raw.get("dedup_window", defaults.dedup_window)
    dedup_window = str(dedup_raw).strip() if dedup_raw not in (None, "") else defaults.dedup_window

    try:
        max_per_minute = int(raw.get("max_per_minute", defaults.max_per_minute))
    except (TypeError, ValueError):
        max_per_minute = defaults.max_per_minute
    if max_per_minute < 0:
        max_per_minute = defaults.max_per_minute

    substrate_raw = raw.get("substrate")
    substrate_raw = substrate_raw if isinstance(substrate_raw, dict) else {}
    substrate = NotificationsSubstrateConfig(
        asks=bool(substrate_raw.get("asks", defaults.substrate.asks)),
        task_end=bool(substrate_raw.get("task_end", defaults.substrate.task_end)),
    )

    return NotificationsConfig(
        enabled=bool(raw.get("enabled", defaults.enabled)),
        block_enforced=bool(raw.get("block_enforced", defaults.block_enforced)),
        block_would_block=bool(raw.get("block_would_block", defaults.block_would_block)),
        hitl_approval=bool(raw.get("hitl_approval", defaults.hitl_approval)),
        sources=sources,
        dedup_window=dedup_window,
        max_per_minute=max_per_minute,
        substrate=substrate,
    )


def _merge_routing(raw: dict[str, Any] | None) -> RoutingConfig:
    """Build a :class:`RoutingConfig` from the YAML ``routing:`` block."""
    if not isinstance(raw, dict):
        return RoutingConfig()

    def mapping(name: str) -> dict[str, Any]:
        value = raw.get(name)
        return copy.deepcopy(value) if isinstance(value, dict) else {}

    def mapping_list(name: str) -> list[dict[str, Any]]:
        value = raw.get(name)
        if not isinstance(value, list):
            return []
        return [copy.deepcopy(entry) for entry in value if isinstance(entry, dict)]

    return RoutingConfig(
        enabled=_coerce_bool(raw.get("enabled", False)),
        version=str(raw.get("version", "") or ""),
        port=_as_int(raw.get("port", 0), 0),
        algorithm=str(raw.get("algorithm", "") or ""),
        remote=mapping("remote"),
        models=mapping_list("models"),
        signals=mapping("signals"),
        decisions=mapping_list("decisions"),
        classifier=str(raw.get("classifier", "") or ""),
        min_confidence=_optional_float(raw.get("min_confidence")) or 0.0,
        on_classifier_error=str(raw.get("on_classifier_error", "") or ""),
        default_alias=str(raw.get("default_alias", "") or ""),
        categories=mapping("categories"),
        allow_user_override=_coerce_bool(raw.get("allow_user_override", False)),
        sensitive=mapping("sensitive"),
        systemone=mapping("systemone"),
        route_only=mapping("route_only"),
        admin=mapping("admin"),
        context=mapping("context"),
    )


def _merge_fleet(raw: dict[str, Any] | None) -> FleetConfig:
    """Build a :class:`FleetConfig` from the YAML ``fleet:`` block."""
    if not isinstance(raw, dict):
        return FleetConfig()
    defaults = FleetConfig()
    return FleetConfig(
        enabled=_coerce_bool(raw.get("enabled", False)),
        api_token_env=str(raw.get("api_token_env", defaults.api_token_env) or defaults.api_token_env),
        tenant_tokens_env=str(raw.get("tenant_tokens_env", "") or ""),
        mqtt_broker_url=str(raw.get("mqtt_broker_url", "") or ""),
        mqtt_user_env=str(raw.get("mqtt_user_env", defaults.mqtt_user_env) or defaults.mqtt_user_env),
        mqtt_pass_env=str(raw.get("mqtt_pass_env", defaults.mqtt_pass_env) or defaults.mqtt_pass_env),
        mqtt_require_tls=_coerce_bool(raw.get("mqtt_require_tls", False)),
        ota_key_env=str(raw.get("ota_key_env", defaults.ota_key_env) or defaults.ota_key_env),
        emergency_key_env=str(raw.get("emergency_key_env", defaults.emergency_key_env) or defaults.emergency_key_env),
        device_key_env=str(raw.get("device_key_env", defaults.device_key_env) or defaults.device_key_env),
        auto_register=_coerce_bool(raw.get("auto_register", False)),
        allow_key_over_http=_coerce_bool(raw.get("allow_key_over_http", False)),
        trust_proxy_headers=_coerce_bool(raw.get("trust_proxy_headers", False)),
        verdict_cache_size=_as_int(raw.get("verdict_cache_size", 4096), 4096),
        policy_compiler_path=str(raw.get("policy_compiler_path", "") or ""),
    )


def default_config() -> Config:
    """Return a Config with all defaults applied (mirrors DefaultConfig in Go)."""
    data_dir = str(default_data_path())
    return Config(
        data_dir=data_dir,
        audit_db=os.path.join(data_dir, AUDIT_DB_NAME),
        quarantine_dir=os.path.join(data_dir, "quarantine"),
        plugin_dir=os.path.join(data_dir, "plugins"),
        policy_dir=os.path.join(data_dir, "policies"),
        environment=detect_environment(),
        asset_policy=AssetPolicyConfig(),
        scanners=ScannersConfig(
            codeguard=os.path.join(data_dir, "codeguard-rules"),
        ),
        firewall=FirewallConfig(
            config_file=os.path.join(data_dir, "firewall.yaml"),
            rules_file=os.path.join(data_dir, "firewall.pf.conf"),
        ),
        guardrail=GuardrailConfig(),
        ai_discovery=AIDiscoveryConfig(
            enabled=True,
            confidence_policy_path=os.path.join(data_dir, "confidence.yaml"),
            # New installs enable the user-level runtime planes. Plane C reads
            # privileged host telemetry and remains an explicit opt-in.
            runtime=AIRuntimeConfig(
                enabled=True,
                planes=list(USER_RUNTIME_PLANES),
                enable_host_plane=False,
            ),
        ),
        gateway=GatewayConfig(
            device_key_file=os.path.join(data_dir, "device.key"),
        ),
    )


def prepare_fresh_v8_config(cfg: Config) -> Config:
    """Mark a never-persisted default config as a current-schema source.

    Capturing dataclass defaults as the baseline means the first save writes
    only explicit first-run choices, plus ``config_version``
    (:func:`new_config_version`, so a fresh install has nothing to migrate and
    an older release's installer still takes it) and the canonical
    ``observability`` block.
    """

    if cfg is None or cfg._source_config_version != 0:
        raise ValueError("fresh v8 configuration requires an unversioned default")
    cfg._source_config_version = new_config_version()
    cfg._loaded_v8_modeled_snapshot = copy.deepcopy(_config_to_dict(cfg))
    return cfg


def saved_hook_fail_mode_scope(guardrail: Any, connector: str = "") -> str:
    """Where an explicitly saved ``hook_fail_mode`` that decides ``connector`` lives.

    ``"connector"`` for the connector's own saved mode, ``"global"`` for a
    saved top-level one, ``""`` when none is saved and the policy tier decides
    (:meth:`GuardrailConfig.effective_hook_fail_mode`). A saved mode wins over
    ``guardrail use-pack strict``, so a hint to close an outage names
    ``guardrail fail-mode closed`` then (GAP-0039).
    """
    override = (getattr(guardrail, "connectors", None) or {}).get(connector)
    if override is not None and str(getattr(override, "hook_fail_mode", "") or "").strip():
        return "connector"
    value = str(getattr(guardrail, "hook_fail_mode", "") or "").strip()
    if value and getattr(guardrail, "_hook_fail_mode_saved", True):
        return "global"
    return ""


def outage_block_hint(guardrail: Any, connector: str = "") -> str:
    """The command that makes a per-user ``connector``'s hooks block while the gateway is down.

    ``guardrail fail-mode closed`` (``--connector NAME`` for the connector's
    own save) when a saved open decides it, else the strict policy (GAP-0039).
    """
    scope = saved_hook_fail_mode_scope(guardrail, connector)
    if scope == "connector":
        return f"defenseclaw guardrail fail-mode closed --connector {connector}"
    if scope == "global":
        return "defenseclaw guardrail fail-mode closed"
    return "defenseclaw guardrail use-pack strict"
