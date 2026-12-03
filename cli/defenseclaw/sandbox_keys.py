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

"""The sandbox key table (mirror of internal/config/sandbox_keys.go).

The one place that knows where each sandbox key lives in a config_version 10
document and where config_version 9 (and the Secure Client config_version 8)
kept it. The in-memory model (:class:`defenseclaw.config.SandboxConfig`) is
always the config_version 10 shape: readers of an older document map it here,
and writers translate a key path to the target document's version here.
"""

from __future__ import annotations

import copy
from collections.abc import Mapping
from typing import Any

#: config_version 10 moved the ``openshell:`` block to ``sandbox:`` (one
#: sandbox model for every backend) and ``enterprise.openshell`` to
#: ``enterprise.sandbox.openshell``.
CONFIG_VERSION_V10 = 10

SANDBOX_KEY = "sandbox"
#: The keys only the OpenShell backend reads.
SANDBOX_OPENSHELL_KEY = SANDBOX_KEY + ".openshell"
#: The managed OpenShell provisioning block (config_version 10).
ENTERPRISE_SANDBOX_OPENSHELL_KEY = "enterprise.sandbox.openshell"
#: The block config_version 9 and older kept the sandbox keys in.
LEGACY_SANDBOX_KEY = "openshell"
#: ``enterprise.sandbox.openshell`` before config_version 10.
LEGACY_ENTERPRISE_OPENSHELL_KEY = "enterprise.openshell"

#: The children of a config_version 9 ``openshell:`` block that config_version
#: 10 keeps directly under ``sandbox:``, because every backend reads them.
#: Every other child moves to ``sandbox.openshell`` (Go sandboxSharedKeys).
SANDBOX_SHARED_KEYS = frozenset(
    {
        "enabled",
        "ingress_port",
        "pack",
        "pack_dir",
        "profile",
        "yolo",
        "llm",
        "workdir",
        "egress",
        "approvals",
        "vault",
        "resources",
        "harnesses",
        "wrappers",
        "mcp",
        "admin",
    }
)

#: The config_version 10 ``sandbox.openshell`` children (Go
#: SandboxOpenShellOnlyKeys).
SANDBOX_OPENSHELL_ONLY_KEYS = (
    "binary",
    "gateway",
    "egress_port",
    "keep_headless",
    "image",
    "token_delivery",
    "trusted_ca_bundle",
    "upstream_telemetry",
)

#: The order config_version 9 wrote its ``openshell:`` keys in (the 1.0.11
#: dataclass order), so a v9 save lays out new keys as it always did.
_V9_ORDER = (
    "enabled",
    "binary",
    "gateway",
    "ingress_port",
    "egress_port",
    "pack",
    "pack_dir",
    "profile",
    "yolo",
    "llm",
    "keep_headless",
    "workdir",
    "egress",
    "image",
    "approvals",
    "vault",
    "resources",
    "harnesses",
    "wrappers",
    "mcp",
    "upstream_telemetry",
    "token_delivery",
    "trusted_ca_bundle",
    "admin",
)


class LegacySandboxConflictError(ValueError):
    """A document holds a sandbox block in both its v9 and its v10 place."""

    def __init__(self, old: str, new: str) -> None:
        super().__init__(f"config: {old} and {new} are both set; keep only {new}")
        self.old = old
        self.new = new


class V10OnlySandboxKeyError(ValueError):
    """A config_version 10 sandbox key config_version 9 has no place for."""

    def __init__(self, path: str) -> None:
        super().__init__(f"config: {path} has no config_version 9 form; remove it first")
        self.path = path


def sandbox_key_v9(path: str) -> tuple[str, bool]:
    """The config_version 9 spelling of a config_version 10 key path.

    A path outside the sandbox blocks is returned unchanged. ``ok`` is False
    for a path config_version 9 cannot hold (``sandbox.backend``, a whole
    ``sandbox`` or ``sandbox.openshell`` block, ``enterprise.sandbox``).
    """
    if path in (SANDBOX_KEY, SANDBOX_OPENSHELL_KEY, "enterprise.sandbox"):
        return "", False
    if path.startswith(SANDBOX_OPENSHELL_KEY + "."):
        return LEGACY_SANDBOX_KEY + path[len(SANDBOX_OPENSHELL_KEY) :], True
    if path.startswith(SANDBOX_KEY + "."):
        rest = path[len(SANDBOX_KEY) + 1 :]
        if rest.split(".", 1)[0] not in SANDBOX_SHARED_KEYS:
            return "", False
        return LEGACY_SANDBOX_KEY + "." + rest, True
    if path == ENTERPRISE_SANDBOX_OPENSHELL_KEY or path.startswith(ENTERPRISE_SANDBOX_OPENSHELL_KEY + "."):
        return LEGACY_ENTERPRISE_OPENSHELL_KEY + path[len(ENTERPRISE_SANDBOX_OPENSHELL_KEY) :], True
    if path.startswith("enterprise.sandbox."):
        return "", False
    return path, True


def sandbox_key_v10(path: str) -> tuple[str, bool]:
    """The config_version 10 spelling of a config_version 9 key path.

    A path outside the old blocks is returned unchanged. ``ok`` is False for
    the whole ``openshell`` block, whose children split between ``sandbox``
    and ``sandbox.openshell``.
    """
    if path == LEGACY_SANDBOX_KEY:
        return "", False
    if path.startswith(LEGACY_SANDBOX_KEY + "."):
        rest = path[len(LEGACY_SANDBOX_KEY) + 1 :]
        if rest.split(".", 1)[0] in SANDBOX_SHARED_KEYS:
            return SANDBOX_KEY + "." + rest, True
        return SANDBOX_OPENSHELL_KEY + "." + rest, True
    if path == LEGACY_ENTERPRISE_OPENSHELL_KEY or path.startswith(LEGACY_ENTERPRISE_OPENSHELL_KEY + "."):
        return ENTERPRISE_SANDBOX_OPENSHELL_KEY + path[len(LEGACY_ENTERPRISE_OPENSHELL_KEY) :], True
    return path, True


def sandbox_key_for(config_version: int, path: str) -> tuple[str, bool]:
    """The spelling of the config_version 10 ``path`` in a document of
    ``config_version`` (see :func:`sandbox_key_v9`)."""
    if config_version >= CONFIG_VERSION_V10:
        return path, True
    return sandbox_key_v9(path)


def sandbox_display_key(config_version: int, path: str) -> str:
    """:func:`sandbox_key_for` for messages: the key as the user's file of that
    version spells it, or the config_version 10 key when the older version
    has no spelling for it."""
    spelled, ok = sandbox_key_for(config_version, path)
    return spelled if ok else path


def document_config_version(document: Any) -> int:
    """The config_version a parsed document declares, or 0 when it declares
    none an integer can hold (Go DocumentConfigVersion)."""
    if not isinstance(document, Mapping):
        return 0
    value = document.get("config_version")
    if isinstance(value, bool):
        return 0
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        try:
            return int(value.strip())
        except ValueError:
            return 0
    return 0


def sandbox_section_key(document: Any) -> str:
    """The top-level key that holds the sandbox block in ``document``:
    ``openshell`` before config_version 10, ``sandbox`` from 10."""
    return SANDBOX_KEY if document_config_version(document) >= CONFIG_VERSION_V10 else LEGACY_SANDBOX_KEY


def _split_legacy_section(section: Any) -> Any:
    if not isinstance(section, Mapping):
        return copy.deepcopy(section)
    shared: dict[str, Any] = {}
    backend: dict[str, Any] = {}
    for key, value in section.items():
        (shared if key in SANDBOX_SHARED_KEYS else backend)[key] = copy.deepcopy(value)
    if backend:
        shared[LEGACY_SANDBOX_KEY] = backend
    return shared


def map_legacy_sandbox_document(document: Mapping[str, Any]) -> dict[str, Any]:
    """``document`` with its ``openshell:`` block as ``sandbox:`` (the shared
    keys directly, every other key under ``sandbox.openshell``) and
    ``enterprise.openshell`` as ``enterprise.sandbox.openshell``.

    A new dict is returned; ``document`` is not changed (the moved blocks
    are deep copies, every other value is shared). A document that already
    holds the new block next to the old one is refused
    (:class:`LegacySandboxConflictError`). The caller decides which documents
    to map: the loader maps every document below config_version 10 (Go
    MapLegacySandboxNode).
    """
    out = dict(document)
    if LEGACY_SANDBOX_KEY in out:
        if SANDBOX_KEY in out:
            raise LegacySandboxConflictError(LEGACY_SANDBOX_KEY, SANDBOX_KEY)
        items = []
        for key, value in out.items():
            if key == LEGACY_SANDBOX_KEY:
                items.append((SANDBOX_KEY, _split_legacy_section(value)))
            else:
                items.append((key, value))
        out = dict(items)
    enterprise = out.get("enterprise")
    if isinstance(enterprise, Mapping) and LEGACY_SANDBOX_KEY in enterprise:
        if "sandbox" in enterprise:
            raise LegacySandboxConflictError(LEGACY_ENTERPRISE_OPENSHELL_KEY, "enterprise.sandbox")
        out["enterprise"] = {
            ("sandbox" if key == LEGACY_SANDBOX_KEY else key): (
                {LEGACY_SANDBOX_KEY: copy.deepcopy(value)} if key == LEGACY_SANDBOX_KEY else value
            )
            for key, value in enterprise.items()
        }
    return out


def sandbox_view(document: Any) -> dict[str, Any]:
    """``document`` in the config_version 10 sandbox shape for reading: a
    document below config_version 10 is mapped
    (:func:`map_legacy_sandbox_document`), any other is returned as a
    shallow copy. Never changes ``document``."""
    if not isinstance(document, Mapping):
        return {}
    if document_config_version(document) >= CONFIG_VERSION_V10:
        return dict(document)
    return map_legacy_sandbox_document(document)


def sandbox_section_to_v9(section: Any) -> Any:
    """A config_version 10 ``sandbox`` mapping in the config_version 9
    ``openshell`` shape: the ``sandbox.openshell`` keys back at the top
    level, in the order config_version 9 wrote them.

    ``backend: openshell`` is dropped, because OpenShell is the only backend
    config_version 9 knows; any other value, and any other key
    config_version 9 cannot hold, raises :class:`V10OnlySandboxKeyError`
    (Go MapSandboxNodeToV9). The result is a new mapping.
    """
    if not isinstance(section, Mapping):
        return copy.deepcopy(section)
    flat: dict[str, Any] = {}
    for key, value in section.items():
        if key == LEGACY_SANDBOX_KEY:
            if value is None:
                continue
            if not isinstance(value, Mapping):
                raise V10OnlySandboxKeyError(SANDBOX_OPENSHELL_KEY)
            for child, child_value in value.items():
                flat[child] = copy.deepcopy(child_value)
        elif key == "backend":
            if value not in (None, "openshell"):
                raise V10OnlySandboxKeyError(SANDBOX_KEY + ".backend")
        elif key in SANDBOX_SHARED_KEYS:
            flat[key] = copy.deepcopy(value)
        else:
            raise V10OnlySandboxKeyError(SANDBOX_KEY + "." + key)
    ordered = {key: flat.pop(key) for key in _V9_ORDER if key in flat}
    ordered.update(flat)
    return ordered


def map_sandbox_document_to_v9(document: Mapping[str, Any]) -> dict[str, Any]:
    """The inverse of :func:`map_legacy_sandbox_document`: ``sandbox:`` back to
    ``openshell:`` (:func:`sandbox_section_to_v9`) and
    ``enterprise.sandbox.openshell`` to ``enterprise.openshell``. A new dict
    is returned; ``document`` is not changed."""
    out = dict(document)
    if SANDBOX_KEY in out:
        if LEGACY_SANDBOX_KEY in out:
            raise LegacySandboxConflictError(LEGACY_SANDBOX_KEY, SANDBOX_KEY)
        out = {
            (LEGACY_SANDBOX_KEY if key == SANDBOX_KEY else key): (
                sandbox_section_to_v9(value) if key == SANDBOX_KEY else value
            )
            for key, value in out.items()
        }
    enterprise = out.get("enterprise")
    if isinstance(enterprise, Mapping) and "sandbox" in enterprise:
        if LEGACY_SANDBOX_KEY in enterprise:
            raise LegacySandboxConflictError(LEGACY_ENTERPRISE_OPENSHELL_KEY, "enterprise.sandbox")
        moved: dict[str, Any] = {}
        for key, value in enterprise.items():
            if key != "sandbox":
                moved[key] = value
                continue
            if isinstance(value, Mapping):
                for child in value:
                    if child != LEGACY_SANDBOX_KEY:
                        raise V10OnlySandboxKeyError("enterprise.sandbox." + str(child))
                if LEGACY_SANDBOX_KEY in value:
                    moved[LEGACY_SANDBOX_KEY] = copy.deepcopy(value[LEGACY_SANDBOX_KEY])
        out["enterprise"] = moved
    return out


def sandbox_block_before_v10_message(version: int, *, enterprise: bool = False) -> str:
    """The one refusal of a config_version 10 sandbox block (``sandbox:``, or
    ``enterprise.sandbox:`` when *enterprise*) in a config_version 8 or 9 file:
    it names the block, the block that version keeps those settings in, and
    ``defenseclaw config migrate``, which moves the file to config_version 10.
    Go ``SandboxBlockBeforeV10Message`` returns the same text
    (internal/config/testdata/sandbox_block_messages.json pins both)."""
    if enterprise:
        block, legacy = "enterprise." + SANDBOX_KEY, LEGACY_ENTERPRISE_OPENSHELL_KEY
    else:
        block, legacy = SANDBOX_KEY, LEGACY_SANDBOX_KEY
    return (
        f"config_version {version} files keep the sandbox settings under `{legacy}:`, not `{block}:`; "
        f"move them there, or run `defenseclaw config migrate` to move config.yaml to config_version "
        f"{CONFIG_VERSION_V10}, which reads `{block}:`"
    )


#: The refusal of a config_version 9 sandbox block (``openshell:``,
#: ``enterprise.openshell``) in a config_version 10 file (Go
#: ``V10RetiredKeySummary``); :func:`sandbox_block_in_v10_action` is what to
#: do instead.
V10_RETIRED_KEY_SUMMARY = "a retired configuration key is not accepted in config_version 10"


def sandbox_block_in_v10_action(*, enterprise: bool = False) -> str:
    """The action of the :data:`V10_RETIRED_KEY_SUMMARY` refusal of
    ``openshell:`` (``enterprise.openshell`` when *enterprise*). Go
    ``SandboxBlockInV10Action`` returns the same text
    (internal/config/testdata/sandbox_block_messages.json pins both)."""
    if enterprise:
        return "use " + ENTERPRISE_SANDBOX_OPENSHELL_KEY
    return (
        "move its keys under sandbox (the OpenShell-only keys under sandbox.openshell); "
        "`defenseclaw config migrate` does this for a config_version 9 file"
    )


def sandbox_version_shape_error(document: Any) -> tuple[tuple[str, ...], str] | None:
    """The sandbox block *document*'s config_version does not read, as
    ``(path parts, message)``, or None.

    A config_version 8 or 9 file reads ``openshell:`` and
    ``enterprise.openshell``, so ``sandbox:`` and ``enterprise.sandbox:`` in
    it are refused (:func:`sandbox_block_before_v10_message`); a
    config_version 10 file reads ``sandbox:``, so ``openshell:`` and
    ``enterprise.openshell`` in it are refused
    (:data:`V10_RETIRED_KEY_SUMMARY`). Go refuses the same blocks
    (rejectSandboxBlockBeforeV10, rejectV10RemovedKeys). Every Python reader
    of config.yaml applies this check, so none prints or uses a value from a
    file the loaders refuse."""
    if not isinstance(document, Mapping):
        return None
    version = document.get("config_version")
    if type(version) is not int or version < 8:
        return None
    enterprise = document.get("enterprise")
    if not isinstance(enterprise, Mapping):
        enterprise = {}
    if version < CONFIG_VERSION_V10:
        if SANDBOX_KEY in document:
            return (SANDBOX_KEY,), sandbox_block_before_v10_message(version)
        if SANDBOX_KEY in enterprise:
            return ("enterprise", SANDBOX_KEY), sandbox_block_before_v10_message(version, enterprise=True)
        return None
    if LEGACY_SANDBOX_KEY in document:
        return (LEGACY_SANDBOX_KEY,), f"{V10_RETIRED_KEY_SUMMARY}; {sandbox_block_in_v10_action()}"
    if LEGACY_SANDBOX_KEY in enterprise:
        return (
            ("enterprise", LEGACY_SANDBOX_KEY),
            f"{V10_RETIRED_KEY_SUMMARY}; {sandbox_block_in_v10_action(enterprise=True)}",
        )
    return None


def checked_safe_load(source: Any, *, refusal_error: type[Exception] = ValueError) -> Any:
    """Safe-load a config document and refuse an incompatible sandbox shape.

    The caller chooses its public error type; parsing errors still come from
    PyYAML, so missing or malformed-file handling stays with the caller.
    """
    import yaml

    document = yaml.safe_load(source)
    refused = sandbox_version_shape_error(document)
    if refused is not None:
        raise refusal_error(refused[1])
    return document
