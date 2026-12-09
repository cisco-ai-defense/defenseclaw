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

"""defenseclaw config — inspect and validate configuration.

Subcommands:

* ``config validate`` — parse ``~/.defenseclaw/config.yaml`` and
  return a non-zero exit code on any error. Used both by the operator
  and by the auto-validate hook in ``main.py``.
* ``config show`` — render the config as JSON or YAML with secrets
  masked (observability resolved; every other section as written, with
  defaults for the keys config.yaml leaves out).
* ``config get`` — print one dotted key of that view.
* ``config set`` / ``config unset`` — change one key through the single
  config writer (validated first; refused with exit 3 on a managed device).
* ``config migrate`` — move config.yaml to config_version 10.
* ``config reference`` — render schema-generated v8 reference material.
* ``config path`` — print the filesystem layout DefenseClaw uses.
"""

from __future__ import annotations

import dataclasses
import functools
import json
import os
import re
import stat
from dataclasses import fields, is_dataclass
from pathlib import Path

import click
import yaml

from defenseclaw import config as config_module
from defenseclaw import ux
from defenseclaw.config import gateway_pid_path
from defenseclaw.config_inspect import (
    ConfigInspectError,
    ConfigInspectTimeoutError,
    config_v8_reference,
    config_v8_schema,
    inspect_v8_config,
)
from defenseclaw.connector_contracts import normalize_connector
from defenseclaw.context import AppContext, pass_ctx
from defenseclaw.file_permissions import UNSAFE_PATH_NAMESPACE_VIEW
from defenseclaw.guardrail_roster import check_guardrail_connector_roster, guardrail_enabled
from defenseclaw.observability.v8_config import (
    MAX_SOURCE_BYTES,
    RETIRED_KEY_ACTION_PREFIX,
    V8ConfigError,
    load_config_value,
    load_masked_v8,
    load_masked_v8_with_source,
    load_validate_v8,
    retired_key_replacement,
)
from defenseclaw.webhooks.writer import redact_webhook_url

# Field names here catch both the bare form (``api_key``) and the
# suffixed form (``virustotal_api_key``). We deliberately exclude any
# field ending in ``_env`` because those hold env-var *names* (e.g.
# ``JUDGE_API_KEY``), not the secret values themselves.
_SECRET_FIELDS = (
    "api_key",
    "token",
    "secret",
    "password",
    "hec_token",
    "private_key",
    "pepper",
)

_V8_VERSION_LINE = re.compile(
    rb"(?m)^config_version\s*:\s*"
    rb"(?:(?:!!int|tag:yaml\.org,2002:int)\s+)?"
    rb"(?:[89]|10|['\"](?:[89]|10)['\"])\s*(?:#.*)?$"
)
_MAX_VERSION_PROBE_BYTES = 4 * 1024 * 1024 + 1


@click.group("config")
@click.pass_context
def config_cmd(ctx: click.Context) -> None:
    """Inspect and validate DefenseClaw configuration."""

    # The root command lets this group run while an unconverted 0.8.x source
    # still exists, so ``validate`` can explain a file the root preflight would
    # only refuse, and ``reference`` reads no file. Every other subcommand needs
    # a current-schema source and stops with the one instruction.
    subcommand = ctx.invoked_subcommand
    path = config_module.config_path()
    if (
        subcommand
        and subcommand not in {"validate", "reference"}
        and path.exists()
        and not _looks_like_v8_config(str(path))
    ):
        message = _not_current_message(str(path))
        if subcommand in _WRITER_SUBCOMMANDS:
            # Nothing was written; say so, as for a malformed file (GAP-0056).
            message += " config.yaml was not changed."
        raise click.ClickException(message)


#: The config subcommands that write config.yaml.
_WRITER_SUBCOMMANDS = frozenset({"set", "unset", "migrate"})


# ---------------------------------------------------------------------------
# validate
# ---------------------------------------------------------------------------


@config_cmd.command("validate")
@click.option("--quiet", is_flag=True, help="Exit 0/1 with no stdout output.")
def config_validate(quiet: bool) -> None:
    """Verify the config file parses and references valid enums."""
    result = validate_config()
    if quiet:
        # A file that is not there is nothing valid, as for status and doctor
        # (GAP-2341).
        raise SystemExit(0 if result.ok and result.exists and not result.not_checked else 1)

    click.echo()
    click.echo(f"  {ux.bold('Config:')} {result.path}")
    if result.exists:
        ux.ok("file exists", indent="  ")
    else:
        # Nothing to check, so nothing is called valid: exit 1 like status
        # and doctor (GAP-2341).
        ux.warn(f"file does not exist yet — {config_module.first_run_hint()}")
        click.echo()
        raise SystemExit(1)

    if result.not_checked:
        # Nothing was judged, so nothing is called valid (GAP-1395).
        ux.warn(f"not checked: {result.not_checked}", indent="  ")
        click.echo()
        raise SystemExit(1)
    if result.parse_error:
        ux.err(f"parse error: {result.parse_error}", indent="  ")
    elif result.ok:
        ux.ok("syntax OK", indent="  ")

    for issue in result.errors:
        ux.err(issue.removeprefix("Error: ").removeprefix("Error: "), indent="  ")
    for warning in result.warnings:
        ux.warn(warning, indent="  ")

    # The file is checked, not the running gateway: say when the gateway has
    # not applied it (GAP-0352, GAP-0363).
    from defenseclaw.gateway import current_gateway_reload_notice

    if notice := current_gateway_reload_notice():
        ux.warn(notice, indent="  ")
    click.echo()
    if not result.ok:
        raise SystemExit(1)
    ux.ok("config is valid", indent="  ")


# ---------------------------------------------------------------------------
# show
# ---------------------------------------------------------------------------


@config_cmd.command("show")
@click.option(
    "--format",
    "fmt",
    type=click.Choice(["yaml", "json"], case_sensitive=False),
    default="yaml",
    show_default=True,
    help="Output format.",
)
@click.option("--source", is_flag=True, help="Show config.yaml as written (secrets masked), unresolved.")
@click.option(
    "--effective",
    is_flag=True,
    help="Show only the observability section, resolved with its defaults and expansions.",
)
@click.option(
    "--provenance",
    is_flag=True,
    help="With --effective, also show where each observability setting comes from.",
)
@click.option(
    "--section",
    metavar="NAME",
    default=None,
    help="Show one top-level section, for example asset_policy, guardrail or observability.",
)
@pass_ctx
def config_show(
    app: AppContext,
    fmt: str,
    source: bool,
    effective: bool,
    provenance: bool,
    section: str | None,
) -> None:
    """Show the configuration with secrets masked.

    Every section is shown: the values config.yaml sets plus the defaults
    that apply to the keys it leaves out, with the observability section
    resolved the way the gateway runs it. --source shows only what
    config.yaml sets. Read one value with 'defenseclaw config get KEY', for
    example asset_policy.enabled.
    """
    _managed_view_note()
    data = _show_data(app, source=source, effective=effective, provenance=provenance)
    if section:
        view = "effective" if (effective or provenance) else ("source" if source else "full")
        data = _select_section(data, section, view=view)
    if provenance:
        effective_observability = data.get("observability")
        if isinstance(effective_observability, dict):
            effective_observability = dict(effective_observability)
            annotations = effective_observability.pop("provenance", [])
            data["observability"] = effective_observability
        else:
            annotations = []
        data["_provenance"] = {
            "basis": "canonical_go_effective_plan",
            "annotations": annotations,
        }
    _emit(data, fmt)


@config_cmd.command("get")
@click.argument("key")
@click.option(
    "--format",
    "fmt",
    type=click.Choice(["yaml", "json"], case_sensitive=False),
    default="yaml",
    show_default=True,
    help="Format of a section or list value.",
)
@click.option(
    "--effective",
    is_flag=True,
    help="Print the value the gateway enforces and where it comes from "
    "(config.yaml, the rule pack's default, the derived scanner gate).",
)
@pass_ctx
def config_get(app: AppContext, key: str, fmt: str, effective: bool) -> None:
    """Print one configuration value (secrets masked).

    KEY is a dotted path with [i] list indexes, such as asset_policy.enabled or
    asset_policy.skill.denied[0].name. A key config.yaml leaves out prints
    its default, with a note on stderr. With --effective, guardrail levels
    (guardrail.block_at, guardrail.connectors.<c>.alert_at) and admission[.<type>]
    print what the gateway resolves them to, and enterprise.kernel[.<key>]
    (or its old name enterprise.tetragon[.<key>]) what the managed Linux
    sensor helper runs; admission keys config.yaml leaves
    out always print that resolved value, as do guardrail.cisco_trust_level, guardrail.profile_selection and
    the guardrail levels when unset. Exits 1 when the key has no value
    and no default, and 2 for an unknown section.
    """
    from defenseclaw.config_writer import parse_path

    if not key.strip():
        raise click.UsageError("KEY must be a dotted path such as asset_policy.enabled")
    try:
        parts = list(parse_path(key.strip()))
    except ValueError as exc:
        raise click.UsageError(str(exc)) from exc
    _managed_view_note()
    # One parse of the source serves the value, the "not set" note and the
    # written checks of a key outside observability; the observability plan
    # and the full validation of every section are left to config show and
    # config validate (GAP-0276).
    written = _masked_source(str(config_module.config_path()), app) if parts[0] != "observability" else None
    if parts[:2] == ["admission", "defaults"] and not _written_in_source(app, parts, written):
        raise click.ClickException(
            f"{key} is not set. admission.defaults is an optional layer shared by skill, mcp and plugin; "
            "run 'defenseclaw config get admission.skill' (or mcp, plugin) to see the policy in force."
        )
    if effective or (_resolves_when_unset(parts) and not _written_in_source(app, parts, written)):
        try:
            resolved = _effective_value(app, parts)
        except (ValueError, yaml.YAMLError, V8ConfigError, config_module.ConfigVersionError) as exc:
            raise click.ClickException(
                f"Cannot read effective configuration: {exc}. Fix config.yaml, then run defenseclaw config validate; "
                "a running gateway keeps its last good configuration."
            ) from exc
        if resolved is not None:
            value, source = resolved
            click.echo(f"(source: {source})", err=True)
            _echo_value(value, fmt)
            return
    if written is not None:
        profile_key = parts[:2] in (["guardrail", "profiles"], ["guardrail", "profile_assignments"])
        view = _merge_defaults(written, _v8_defaults(app, profiles=profile_key))
        _resolve_defaults(app, view, written, profiles=profile_key)
    else:
        view = _key_view(app, parts)
    found, value = _lookup(view, parts)
    if not found and written is not None:
        # The resolved admission view writes an action as its shorthand; the
        # source may set one lifecycle field of it (GAP-0103).
        found, value = _lookup(written, parts)
    if not found and written is None:
        # The resolved observability plan folds observability.defaults into
        # its destinations, so a key config.yaml sets there printed "not set"
        # right after config set wrote it (GAP-1901): read it as written.
        found, value = _lookup(_written_config() or {}, parts)
    if not found:
        found, value = _admission_lifecycle_field(view, parts)
    if not found:
        # A key the CLI's own config model does not carry still has the
        # default the schema declares (GAP-1622).
        found, value = _schema_default(parts)
    if not found:
        if _is_destination_key(parts):
            raise click.ClickException(_destination_not_set(key, parts, view))
        sections = _v8_sections() or set(view)
        if parts[0] not in view and parts[0] not in sections:
            available = ", ".join(sorted(sections)) or "none"
            raise click.UsageError(f"no configuration section '{parts[0]}'. Sections: {available}")
        if parts[0] not in view:
            raise click.ClickException(
                f"{key} is not set: config.yaml has no '{parts[0]}' section and it has no defaults."
            )
        raise click.ClickException(
            f"{key} is not set and has no default. "
            f"Run 'defenseclaw config show --section {parts[0]}' to see the keys it has."
        )
    if parts[0] != "observability":
        if written is None:
            written = _show_data(app, source=True, effective=False, provenance=False)
        if not _lookup(written, parts)[0] and not (
            _admission_lifecycle_field(written, parts)[0]
        ):
            click.echo(f"(default: config.yaml does not set {key})", err=True)
        elif effective:
            click.echo(f"(source: {config_module.config_path()})", err=True)
    _echo_value(value, fmt)


def _managed_view_note() -> None:
    """Say, on a managed device, that the gateway enforces the administrator's config.

    A per-user config.yaml (or the built-in defaults when there is none) is not what
    the managed gateway runs, so reading it must not look like the enforced value
    (GAP-0207)."""
    from defenseclaw.config_writer import machine_managed_standalone

    if machine_managed_standalone():
        click.echo(
            "(this device is managed: the gateway enforces the administrator's config, "
            "not a per-user config.yaml)",
            err=True,
        )


def _is_destination_key(parts: list) -> bool:
    return parts[:2] == ["observability", "destinations"]


def _key_view(app: AppContext, parts: list) -> dict:
    """The document a key is read from: config.yaml as written for the
    observability destinations, the resolved defaults for everything else.

    config set indexes the destinations as written in config.yaml; the
    resolved plan also lists the generated ones, such as local-sqlite at
    index 0, so reading the plan would answer for indexes set cannot edit
    (GAP-0008, GAP-0154).
    """
    return _show_data(app, source=_is_destination_key(parts), effective=False, provenance=False)


def _written_config() -> dict | None:
    """config.yaml as written ({} before it exists), or None when it cannot
    be read or does not parse."""
    cfg_path = str(config_module.config_path())
    if not os.path.isfile(cfg_path):
        return {}
    try:
        return dict(load_validate_v8(Path(cfg_path).read_bytes(), source_name=cfg_path).masked)
    except (OSError, V8ConfigError, RuntimeError):
        return None


def _destination_not_set(key: str, parts: list, written: dict) -> str:
    listed = _lookup(written, parts[:2])[1]
    count = len(listed) if isinstance(listed, list) else 0
    if count == 0:
        return (
            f"{key} is not set: config.yaml lists no destinations. Add one with "
            "'defenseclaw setup observability add'; 'defenseclaw config show --effective' "
            "shows the generated ones."
        )
    if len(parts) > 2 and isinstance(parts[2], int) and parts[2] >= count:
        noun = "destination" if count == 1 else "destinations"
        return f"{key} is not set: the index is out of range (config.yaml lists {count} {noun})."
    return (
        f"{key} is not set in config.yaml. 'defenseclaw config show --effective' shows the "
        "value the gateway resolves."
    )


def _masked_source(cfg_path: str, app: AppContext) -> dict | None:
    """config.yaml as written, secrets masked, from one parse without the full
    validation; None when it is not a v8 or later source (GAP-0276). The
    parse also serves the read-only load of _loaded_config without profiles."""
    if not _looks_like_v8_config(cfg_path):
        return None
    try:
        masked, app._config_source = load_masked_v8_with_source(Path(cfg_path).read_bytes(), source_name=cfg_path)
        return masked
    except OSError as exc:
        raise click.ClickException(f"cannot read configuration source: {exc}") from exc
    except (V8ConfigError, RuntimeError) as exc:
        raise click.ClickException(str(exc)) from exc


def _written_in_source(app: AppContext, parts: list, written: dict | None = None) -> bool:
    """Whether config.yaml itself sets the key (a v8 or later source only)."""
    if written is not None:
        return _lookup(written, parts)[0]
    if not _looks_like_v8_config(str(config_module.config_path())):
        return True
    return _lookup(_show_data(app, source=True, effective=False, provenance=False), parts)[0]


def _echo_value(value: object, fmt: str) -> None:
    if isinstance(value, (dict, list)) or fmt.lower() == "json":
        _emit(value, fmt)
    elif isinstance(value, bool):
        click.echo("true" if value else "false")
    elif value is None:
        click.echo("null")
    else:
        click.echo(str(value))


_LEVEL_KEYS = ("block_at", "alert_at")
_ADMISSION_TYPES = ("skill", "mcp", "plugin")
_TRUST_KEY = ["guardrail", "cisco_trust_level"]
_PROFILE_SELECTION_KEY = ["guardrail", "profile_selection"]


def _hook_fail_mode_connector(parts: list) -> str | None:
    """The connector ("" for the global key) of a guardrail hook_fail_mode key, else None."""
    if parts == ["guardrail", "hook_fail_mode"]:
        return ""
    if len(parts) == 4 and parts[:2] == ["guardrail", "connectors"] and parts[3] == "hook_fail_mode":
        return parts[2]
    return None


def _resolves_when_unset(parts: list) -> bool:
    """Keys whose default is resolved (a rule pack level, the Cisco trust
    level, the hook fail mode, the admission and update sections) rather than
    blank."""
    return (
        parts[0] in ("admission", "update")
        or parts == _TRUST_KEY
        or parts == _PROFILE_SELECTION_KEY
        or (parts[0] == "guardrail" and parts[-1] in _LEVEL_KEYS)
        or _hook_fail_mode_connector(parts) is not None
    )


def _loaded_config(app: AppContext, *, profiles: bool = True):
    """The configuration, loaded once per command: config get read it in
    up to three helpers, each a full parse and validation of every profile
    (GAP-0276). Without profiles, and no full load yet, it is the read-only
    load that leaves the guardrail profiles out (config get of a key outside
    them); that view is never saved and never becomes app.cfg."""
    if app.cfg is not None:
        return app.cfg
    if not profiles:
        view = getattr(app, "_cfg_without_profiles", None)
        if view is None:
            view = config_module.load(
                without_guardrail_profiles=True, parsed_source=getattr(app, "_config_source", None)
            )
            app._cfg_without_profiles = view
        return view
    app.cfg = config_module.load()
    return app.cfg


def _effective_value(app: AppContext, parts: list[str]) -> tuple[object, str] | None:
    """The resolved value of a guardrail level or admission.<type> key and its
    source, as the gateway resolves them; None for any other key."""
    cfg = _loaded_config(app)
    if parts[0] == "guardrail" and parts[-1] in _LEVEL_KEYS:
        if len(parts) == 2:
            connector = ""
        elif len(parts) == 4 and parts[1] == "connectors":
            connector = parts[2]
        else:
            return None
        from defenseclaw.policy_catalog import level_name, pack_profile, scope_levels, scope_pack_path

        levels = scope_levels(cfg, connector)
        which = parts[-1]
        source = levels.block_source if which == "block_at" else levels.alert_source
        value = level_name(levels.block_rank if which == "block_at" else levels.alert_rank)
        if source == "pack":
            label = f"pack-default:{pack_profile(scope_pack_path(cfg, connector))}"
        elif source == "global":
            label = f"config:guardrail.{which}"
        else:
            label = f"config:guardrail.connectors.{connector}.{which}"
        if which == "alert_at" and levels.alert_clamped:
            label += " (clamped to block_at)"
        return value, label
    hook_connector = _hook_fail_mode_connector(parts)
    if hook_connector is not None:
        # The one resolver the hooks, init, doctor and status read: a key
        # config.yaml leaves out is the mode the deployment runs, never the
        # model placeholder.
        return cfg.guardrail.hook_fail_mode_resolution(hook_connector)
    if parts == _TRUST_KEY:
        written = str(getattr(cfg.guardrail, "cisco_trust_level", "") or "").strip().lower()
        if written in ("full", "advisory", "none"):
            return written, "config:guardrail.cisco_trust_level"
        return "full", "builtin"
    if parts == _PROFILE_SELECTION_KEY:
        # Unset is strictest, as the gateway resolves it
        # (GuardrailConfig.EffectiveProfileSelection).
        if str(getattr(cfg.guardrail, "profile_selection", "") or "").strip():
            return cfg.guardrail.effective_profile_selection(), "config:guardrail.profile_selection"
        return "strictest", "builtin"
    if parts[0] == "update" and len(parts) <= 2:
        data, sources = _update_view(cfg)
        if len(parts) == 1:
            return data, _whole_source(sources)
        return (data[parts[1]], sources[parts[1]]) if parts[1] in data else None
    if parts[0] == "admission" and (len(parts) == 1 or parts[1] in _ADMISSION_TYPES):
        if len(parts) == 1:
            views = {name: _admission_view(cfg, name) for name in _ADMISSION_TYPES}
            return (
                {name: data for name, (data, _) in views.items()},
                ", ".join(f"{name}={_whole_source(sources)}" for name, (_, sources) in views.items()),
            )
        data, sources = _admission_view(cfg, parts[1])
        found, value = _lookup(data, parts[2:]) if len(parts) > 2 else (True, data)
        if not found:
            # One lifecycle field of an action the compiled view writes as a
            # shorthand, from that action, never from config.yaml: Secure
            # Client enforces data.json, not the written source.
            found, value = _admission_lifecycle_field({"admission": {parts[1]: data}}, parts)
        if not found:
            return None
        return value, sources.get(parts[2], _whole_source(sources)) if len(parts) > 2 else _whole_source(sources)
    if parts[:2] == ["enterprise", "tetragon"] and len(parts) <= 3:
        return _tetragon_effective_value(app, cfg, parts[2:])
    if parts[:2] == ["enterprise", "kernel"] and len(parts) <= 3:
        return _tetragon_effective_value(app, cfg, parts[2:], kernel=True)
    return None


def _tetragon_effective_value(
    app: AppContext, cfg: object, rest: list, *, kernel: bool = False
) -> tuple[object, str] | None:
    """enterprise.tetragon[.<key>], or with ``kernel`` enterprise.kernel[.<key>]
    (read from its old name when only that one is written), as the managed
    Linux sensor helper runs it."""
    from defenseclaw.config import effective_kernel, effective_tetragon
    from defenseclaw.platform_support import host_os

    written = _show_data(app, source=True, effective=False, provenance=False)
    effective = effective_kernel if kernel else effective_tetragon
    try:
        view = effective(
            written,
            deployment_mode=str(getattr(cfg, "deployment_mode", "") or ""),
            runtime=getattr(getattr(cfg, "ai_discovery", None), "runtime", None),
            os_name=host_os(),
        )
    except ValueError as exc:
        raise click.ClickException(str(exc)) from exc
    if not rest:
        return (
            {key: value for key, (value, _) in view.items()},
            ", ".join(f"{key}={source}" for key, (_, source) in view.items()),
        )
    return view.get(str(rest[0]))


def _update_view(cfg: object) -> tuple[dict, dict[str, str]]:
    """``update:`` with its defaults resolved (the update notice on, the stable
    channel, the official release feed), and where each value comes from."""
    from defenseclaw.upgrade_shim import OFFICIAL_SOURCE

    written = getattr(cfg, "update", None)
    check = getattr(written, "check", None)
    channel = str(getattr(written, "channel", "") or "")
    source = str(getattr(written, "source", "") or "")
    data = {
        "check": True if check is None else bool(check),
        "channel": channel or "stable",
        "source": source or OFFICIAL_SOURCE,
    }
    sources = {
        name: f"config:update.{name}" if is_set else "builtin"
        for name, is_set in (("check", check is not None), ("channel", bool(channel)), ("source", bool(source)))
    }
    return data, sources


def _whole_source(sources: dict[str, str]) -> str:
    """The source of a whole asset type: every field that config.yaml or the
    scanner gate sets, else builtin."""
    labels = list(dict.fromkeys(label for label in sources.values() if label != "builtin"))
    return ", ".join(labels) or "builtin"


_ADMISSION_FIELDS = (
    "actions",
    "scan_on_install",
    "allow_list_bypass_scan",
    "scanner_overrides",
    "first_party_allow_list",
)


def _admission_layer_key(parts: list) -> bool:
    """Whether *parts* name a field of admission.defaults or admission.<type>."""
    if len(parts) < 2 or parts[0] != "admission" or parts[1] not in ("defaults", *_ADMISSION_TYPES):
        return False
    if len(parts) == 4 and parts[2] == "actions":
        return str(parts[3]).lower() in ("critical", "high", "medium", "low", "info")
    return len(parts) == 2 or (len(parts) == 3 and parts[2] in _ADMISSION_FIELDS)


def _admission_view(cfg: object, target_type: str) -> tuple[dict, dict[str, str]]:
    """The admission policy of one asset type as the gateway enforces it, and
    where each field comes from."""
    from defenseclaw.enforce.admission import ADMISSION_SEVERITY_ORDER, action_label, compile_admission

    compiled = compile_admission(cfg, target_type)
    data = {
        "scan_on_install": compiled.scan_on_install,
        "allow_list_bypass_scan": compiled.allow_list_bypass_scan,
        "actions": {
            sev.lower(): action_label(compiled.actions[sev])
            for sev in ADMISSION_SEVERITY_ORDER
            if sev in compiled.actions
        },
        "scanner_overrides": {
            scanner: {sev.lower(): action_label(action) for sev, action in actions.items()}
            for scanner, actions in compiled.scanner_overrides.items()
        },
        "first_party_allow_list": [
            {"name": name, "source_path_contains": list(paths)}
            for name, paths in compiled.first_party_allow.items()
        ],
    }
    return data, compiled.field_sources or {"actions": compiled.source}


# ---------------------------------------------------------------------------
# set / unset / migrate (the single config writer)
# ---------------------------------------------------------------------------

#: Exit code for a change refused on a managed device.
MANAGED_EXIT_CODE = 3


def _unloaded_signature_pack_notes(cfg: object) -> list[str]:
    """Configured signature packs the gateway leaves out (a missing file, a
    pin that does not match). The change still applies; discovery is blind to
    the agents those packs describe until they are fixed (GAP-0232)."""
    discovery = getattr(cfg, "ai_discovery", None)
    if not getattr(discovery, "enabled", False) or not getattr(discovery, "signature_packs", None):
        return []
    try:
        from defenseclaw.inventory import ai_signatures

        _total, refused = ai_signatures.refused_packs(cfg)
    except Exception:  # noqa: BLE001 - the change is committed; the note is best effort
        return []
    return [
        f"Warning: signature pack {pack.path} is not loaded ({pack.reason}); "
        "every other setting applies. See: defenseclaw doctor"
        for pack in refused
    ]


def _custom_pack_registration_notes(changes: list) -> list[str]:
    """Registered ``guardrail.custom_packs`` pins the gateway will not load.

    ``config set guardrail.custom_packs.<name>`` stores a path and a pin without
    reading the pack, so a pin that does not match the files (a CRLF copy of an
    LF pack, a pack edited after it was pinned) or a pack that fails validation
    was accepted in silence and only ``guardrail use-pack`` refused it later.
    The change still applies, as before; name what will not load and the command
    that pins the files, with the strict digest check unchanged (GAP-1076)."""
    from defenseclaw.config_writer import parse_path

    names: list[str] = []
    for change in changes:
        if getattr(change, "unset", False):
            continue
        try:
            parts = list(parse_path(getattr(change, "path", "")))
        except ValueError:
            continue
        if parts[:2] != ["guardrail", "custom_packs"]:
            continue
        value = getattr(change, "value", None)
        if len(parts) == 2 and isinstance(value, dict):
            names.extend(name for name in value if isinstance(name, str))
        elif len(parts) >= 3 and isinstance(parts[2], str):
            names.append(parts[2])
    if not names:
        return []
    try:
        from defenseclaw import policy_catalog, rulepack_validation

        packs = getattr(config_module.load().guardrail, "custom_packs", None) or {}
        notes: list[str] = []
        for name in dict.fromkeys(names):
            pin = packs.get(name)
            if pin is None:
                continue
            path = policy_catalog.normalize_pack_path(str(getattr(pin, "path", "") or ""))
            shown = rulepack_validation.safe_display_path(path)
            head = f"Warning: guardrail.custom_packs.{name} is registered but will not load"
            if not path or not os.path.isdir(path):
                notes.append(
                    f"{head}: {shown} is not a folder. "
                    f"Fix the path: defenseclaw config set guardrail.custom_packs.{name}.path <folder>"
                )
                continue
            try:
                result = rulepack_validation.validate_rule_pack(path)
            except rulepack_validation.RulePackValidationBridgeError:
                continue
            if not result.valid:
                issue = result.error
                detail = f" ({issue.code} at {issue.path}: {issue.reason})" if issue is not None else ""
                notes.append(
                    f"{head}: the pack at {shown} is invalid{detail}. See: defenseclaw guardrail validate-pack {shown}"
                )
                continue
            files_digest = str((result.summary or {}).get("files_digest", "") or "").lower()
            pinned = str(getattr(pin, "digest", "") or "").strip().lower().removeprefix("sha256:")
            if files_digest and pinned and files_digest != pinned:
                notes.append(
                    f"{head}: its digest sha256:{pinned} does not match the files in {shown} (sha256:{files_digest}). "
                    "Review the pack, then pin it: defenseclaw config set "
                    f"guardrail.custom_packs.{name}.digest sha256:{files_digest}"
                )
        return notes
    except Exception:  # noqa: BLE001 - the change is committed; the note is best effort
        return []


def _shadowed_mode_notes(changes: list) -> list[str]:
    """Connectors that keep their own mode after a ``guardrail.mode`` change.

    ``guardrail.connectors.<C>.mode`` wins over the global mode, so a change to
    ``guardrail.mode`` does not reach those connectors. Name each one and the
    command that does (GAP-0259), as ``guardrail mode`` already does."""
    if not any(getattr(change, "path", "") == "guardrail.mode" for change in changes):
        return []
    try:
        from defenseclaw import policy_catalog
        from defenseclaw.commands.cmd_guardrail import _connector_label

        cfg = config_module.load()
        gc = cfg.guardrail
        new_mode = policy_catalog.mode_label(gc.mode)
        notes = []
        for connector in (str(c) for c in cfg.active_connectors()):
            own = gc._connector_override(connector)
            if own is None or not (own.mode or "").strip():
                continue
            kept = policy_catalog.mode_label(own.mode)
            if kept != new_mode:
                notes.append(
                    f"{_connector_label(connector)} keeps its own mode ({kept}); "
                    f"change it with: defenseclaw guardrail mode {new_mode} --connector {connector}"
                )
        return notes
    except Exception:  # noqa: BLE001 - the change is committed; the hint is best effort
        return []


#: Classifiers that run inside the gateway: it reads routing.enabled on a reload
#: without a restart with them. vllm_sr (and any other value, or none) starts a
#: router container at boot, so a change stays restart-bound (rel-1-0-10
#: GAP-1669). RESTART_KEYS stays the conservative list: it cannot see the
#: classifier.
_IN_GATEWAY_ROUTING_CLASSIFIERS = frozenset({"rules", "systemone"})


def _routing_enabled_applies_on_reload(pending: list[str], changed: list[str], path: str) -> str:
    """The in-gateway classifier config.yaml names when routing.enabled is the
    only routing key this write changed (it applies on reload), else ""."""
    if "routing.enabled" not in pending:
        return ""
    if any(key.startswith("routing.") and key != "routing.enabled" for key in changed):
        return ""
    try:
        with open(path, encoding="utf-8") as handle:
            document = yaml.safe_load(handle)
        from defenseclaw.sandbox_keys import sandbox_version_shape_error

        if sandbox_version_shape_error(document) is not None:
            return ""
    except (OSError, yaml.YAMLError):
        return ""
    routing = document.get("routing") if isinstance(document, dict) else None
    classifier = routing.get("classifier") if isinstance(routing, dict) else None
    if isinstance(classifier, str) and classifier.strip() in _IN_GATEWAY_ROUTING_CLASSIFIERS:
        return classifier.strip()
    return ""


def _shadowed_hilt_notes(changes: list) -> list[str]:
    if not any(
        getattr(change, "path", "") == "guardrail.hilt.enabled" and change.value is False
        for change in changes
    ):
        return []
    try:
        cfg = config_module.load()
        enabled = [
            connector for connector in cfg.active_connectors()
            if (own := cfg.guardrail._connector_override(connector)) is not None
            and own.hilt is not None and own.hilt.enabled
        ]
    except Exception:  # noqa: BLE001 - config change already committed; keep the hint best effort.
        return []
    if not enabled:
        return []
    return [
        f"HILT remains on for {', '.join(enabled)} because each connector has its own override; "
        "turn it off with: defenseclaw guardrail hilt off"
    ]


# Connector records the gateway reads from <data_dir> at start that only
# discovery or a first setup write: the agent versions hook contract admission
# checks, and each connector's backup of the agent settings DefenseClaw
# patched (teardown restores it).
_MOVED_DATA_DIR_RECORD = "agent_discovery.json"
_MOVED_DATA_DIR_BACKUP_SUFFIX = "_backup.json"
_HOOK_CREDENTIAL_PATTERN = re.compile(rb"[0-9a-f]{64}")


def _carry_connector_records(old_dir: str, new_dir: str) -> list[str]:
    """Copy the connector records of the old data_dir that the new one lacks.

    After config set data_dir the gateway read agent_discovery.json from the
    new folder, found no agent version and refused every action-mode
    connector, so it could not start until setup ran discovery again, and
    setup rolled back because the gateway would not start (rel-1-0-6
    GAP-0287). Records already in the new folder are kept; the old folder is
    left as it is, so setting data_dir back still works.

    Never as an administrator: under sudo the account's config is resolved,
    data_dir is not limited, and a root copy would put files the user chose
    into any folder root can write (``data_dir /etc/cron.d``). The source is
    opened without following links, so a symlink swapped in after the check
    is refused.
    """
    from defenseclaw.file_permissions import make_private_directory, open_regular_file_no_follow

    try:
        if not old_dir or not new_dir or os.path.samefile(old_dir, new_dir):
            return []
    except OSError:
        if os.path.abspath(old_dir) == os.path.abspath(new_dir):
            return []
    try:
        names = sorted(
            name
            for name in os.listdir(old_dir)
            if name == _MOVED_DATA_DIR_RECORD or name.endswith(_MOVED_DATA_DIR_BACKUP_SUFFIX)
        )
    except OSError:
        return []
    if not names:
        return []
    if config_module._is_admin_process():
        return [
            "Did not copy the connector records to the new data_dir: this command runs as an "
            "administrator. Run defenseclaw setup <connector> as the account to refresh them."
        ]
    copied: list[str] = []
    failed: list[str] = []
    for name in names:
        source = os.path.join(old_dir, name)
        target = os.path.join(new_dir, name)
        try:
            info = os.lstat(source)
            if not stat.S_ISREG(info.st_mode) or os.path.lexists(target):
                continue
            make_private_directory(new_dir)
            with os.fdopen(open_regular_file_no_follow(source, expected_stat=info), "rb") as handle:
                data = handle.read()
            fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
            with os.fdopen(fd, "wb") as handle:
                handle.write(data)
            copied.append(name)
        except OSError as exc:
            failed.append(f"{name}: {exc.strerror or exc}")
    notes = []
    if copied:
        notes.append(f"Copied the connector records to the new data_dir: {', '.join(copied)}.")
    if failed:
        notes.append(
            f"warning: some connector records were not copied to {new_dir} ({'; '.join(failed)}); "
            "if the gateway refuses a connector at start, run: defenseclaw setup <connector>"
        )
    return notes


def _hook_store_entry_is_account_private(path: str, info: os.stat_result) -> bool:
    """Whether *path* is a token file or folder only this account can change.

    POSIX: owned by the effective user, with no group or other access to a
    file and no group or other write on a folder. Windows: the test the
    gateway applies to the same token (``safefile.ValidatePrivateFile``): no
    reparse point on the path, a regular file owned by this account with a
    private DACL. A folder only has to be a real directory there, because a
    token another account put in it fails the file test.
    """
    from defenseclaw.file_permissions import reject_reparse_path, windows_guard_private_file_error

    if os.name == "nt":
        try:
            reject_reparse_path(path)
        except OSError:
            return False
        if stat.S_ISDIR(info.st_mode):
            return True
        return stat.S_ISREG(info.st_mode) and windows_guard_private_file_error(path) is None
    if stat.S_ISDIR(info.st_mode):
        return info.st_uid == os.geteuid() and not info.st_mode & 0o022
    return stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid() and not info.st_mode & 0o077


def _read_moved_hook_credential(path: str) -> bytes:
    """Read an account-owned scoped credential from a private regular file."""
    from defenseclaw.file_permissions import open_regular_file_no_follow

    info = os.lstat(path)
    if not _hook_store_entry_is_account_private(path, info):
        raise OSError("hook credential is not an account-private regular file")
    with os.fdopen(open_regular_file_no_follow(path, expected_stat=info), "rb") as handle:
        data = handle.read(4097)
    token = data.strip()
    if len(data) > 4096 or not _HOOK_CREDENTIAL_PATTERN.fullmatch(token):
        raise OSError("hook credential is not valid")
    return token


def _carry_hook_credentials(old_dir: str, new_dir: str, connectors: list[str]) -> list[str]:
    """Keep existing sessions' scoped credentials valid after a store move."""
    if config_module._is_admin_process() or not old_dir or not new_dir:
        return []
    try:
        if os.path.samefile(old_dir, new_dir):
            return []
    except OSError:
        if os.path.abspath(old_dir) == os.path.abspath(new_dir):
            return []
    from defenseclaw.file_permissions import atomic_write_private_bytes, make_private_directory

    old_hooks = os.path.join(old_dir, "hooks")
    try:
        for directory in (old_dir, old_hooks):
            if not _hook_store_entry_is_account_private(directory, os.lstat(directory)):
                raise OSError("hook credential directory is not account-owned and private")
    except FileNotFoundError:
        return []
    except OSError:
        return [
            "warning: existing hook credentials could not be carried to the new data_dir; "
            "restart active agent sessions after the gateway restart."
        ]

    new_hooks = os.path.join(new_dir, "hooks")
    carried: list[str] = []
    unavailable: list[str] = []
    for name in sorted({normalize_connector(name) for name in connectors}):
        if not re.fullmatch(r"[a-z0-9][a-z0-9_-]*", name):
            continue
        source = os.path.join(old_hooks, f".hook-{name}.token")
        if not os.path.lexists(source):
            continue
        target = os.path.join(new_hooks, f".hook-{name}.token")
        try:
            token = _read_moved_hook_credential(source)
            make_private_directory(new_dir)
            make_private_directory(new_hooks)
            for directory in (new_dir, new_hooks):
                if not _hook_store_entry_is_account_private(directory, os.lstat(directory)):
                    raise OSError("new hook credential directory is not account-owned and private")
            if os.path.lexists(target):
                info = os.lstat(target)
                if not stat.S_ISREG(info.st_mode) or (os.name != "nt" and info.st_uid != os.geteuid()):
                    raise OSError("new hook credential is not an account-owned regular file")
                try:
                    current = _read_moved_hook_credential(target)
                except OSError:
                    current = b""
                if current == token:
                    continue
            atomic_write_private_bytes(target, token + b"\n")
            carried.append(name)
        except OSError:
            unavailable.append(name)
    notes = []
    if carried:
        notes.append("Kept the scoped hook credentials for the new data_dir: " + ", ".join(carried) + ".")
    if unavailable:
        notes.append(
            "warning: scoped hook credentials for " + ", ".join(unavailable) +
            " could not be carried to the new data_dir; restart active agent sessions after the gateway restart."
        )
    return notes


# What `defenseclaw setup <connector>` seals under the data_dir and the
# restarted gateway reads back from the new one: the hook contract lock (the
# agent executable and version hook contract admission trusts; Windows has no
# other source for an agent it cannot run from the gateway) and each
# connector's backup of the agent settings DefenseClaw patched (teardown
# restores it). Without them a moved data_dir left Codex and OpenCode skipped
# ("agent version not probed") and Codex failing closed on a per-user Windows
# install, and on other systems let a restarted gateway take its backup from
# settings that already carry DefenseClaw's hooks (rel-1-0-6 GAP-0801).
_MOVED_DATA_DIR_LOCK = "hook_contract_lock.json"
_MOVED_DATA_DIR_BACKUP_TREE = "connector_backups"
_MOVED_STATE_MAX_FILE_BYTES = 32 << 20
_MOVED_STATE_MAX_ENTRIES = 4096
# A CodeGuard archive holds a copy of the skill folder it replaced, as deep as that folder was, so the
# walk is bounded by the entry count and the length of the path, never by a folder count.
_MOVED_STATE_MAX_PATH_CHARS = 4096


def _state_entry_is_account_owned(path: str, info: os.stat_result) -> bool:
    """Whether no other account could have written *path* (a file or folder).

    These files are copied into a private store, so it does not matter who may
    read the source; it matters that nobody else could have planted it, since
    teardown writes the backups back into the agent's settings. POSIX: owned
    by the effective user, with no group or other write. Windows: no reparse
    point on the path and the one owner and writer trust set of the product
    (this account, SYSTEM, Administrators, TrustedInstaller).
    """
    from defenseclaw.file_permissions import reject_reparse_path, windows_acl_custody_write_error

    if not (stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode)):
        return False
    if os.name == "nt":
        try:
            reject_reparse_path(path)
        except OSError:
            return False
        return windows_acl_custody_write_error(path, allow_current_user=True) is None
    return info.st_uid == os.geteuid() and not info.st_mode & 0o022


def _moved_state_sources(old_dir: str) -> tuple[list[tuple[str, os.stat_result]], list[str]]:
    """The regular files to carry (relative path, lstat) and the paths refused.

    The backup tree comes first and the lock last, so an interrupted copy never
    leaves a lock that claims a backup the new folder does not have.
    """
    files: list[tuple[str, os.stat_result]] = []
    refused: list[str] = []
    pending = [_MOVED_DATA_DIR_BACKUP_TREE, _MOVED_DATA_DIR_LOCK]
    seen = 0
    while pending:
        rel = pending.pop()
        path = os.path.join(old_dir, rel)
        try:
            info = os.lstat(path)
        except FileNotFoundError:
            continue
        except OSError:
            refused.append(rel)
            continue
        seen += 1
        if (
            seen > _MOVED_STATE_MAX_ENTRIES
            or len(rel) > _MOVED_STATE_MAX_PATH_CHARS
            or not _state_entry_is_account_owned(path, info)
        ):
            refused.append(rel)
            continue
        if stat.S_ISDIR(info.st_mode):
            try:
                names = sorted(os.listdir(path), reverse=True)
            except OSError:
                refused.append(rel)
                continue
            pending.extend(os.path.join(rel, name) for name in names)
        elif info.st_size > _MOVED_STATE_MAX_FILE_BYTES:
            refused.append(rel)
        else:
            files.append((rel, info))
    files.sort(key=lambda item: (item[0] == _MOVED_DATA_DIR_LOCK, item[0]))
    return files, refused


class _MovedStateConflictError(OSError):
    """The new data_dir already has something else at a path being carried."""


def _store_moved_state_file(new_dir: str, rel: str, data: bytes) -> bool:
    """Create ``new_dir/rel`` with *data*, private; never replace or follow a link.

    True when the file was created, False when an identical regular file that
    only this account can use was already there (the gateway refuses a lock or
    backup with group or other access, so equal bytes alone do not make it
    usable). Raises :class:`_MovedStateConflictError` for anything else that is
    already there (different bytes, a link, a folder, a file the gateway would
    refuse) and ``OSError`` when a
    folder on the way is a link, belongs to another account or cannot be made.
    On POSIX every folder is opened from the one before it without following
    links, so the destination stays bound while the file is written; Windows
    makes each folder with the private-folder helper, which refuses a reparse
    point.
    """
    from defenseclaw.file_permissions import make_private_directory, open_regular_file_no_follow

    parts = rel.split(os.sep)
    create = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    make_private_directory(new_dir)
    if os.name == "nt":
        current = new_dir
        for part in parts[:-1]:
            current = os.path.join(current, part)
            make_private_directory(current)
        target = os.path.join(current, parts[-1])
        try:
            fd = os.open(target, create, 0o600)
        except FileExistsError:
            try:
                with os.fdopen(open_regular_file_no_follow(target), "rb") as handle:
                    same = handle.read(len(data) + 1) == data and _hook_store_entry_is_account_private(
                        target, os.lstat(target)
                    )
            except OSError as exc:
                raise _MovedStateConflictError(rel) from exc
            if same:
                return False
            raise _MovedStateConflictError(rel) from None
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
        return True

    folder = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
    fd = os.open(new_dir, folder)
    try:
        for part in parts[:-1]:
            try:
                os.mkdir(part, 0o700, dir_fd=fd)
            except FileExistsError:
                pass
            child = os.open(part, folder, dir_fd=fd)
            os.close(fd)
            fd = child
            info = os.fstat(fd)
            if info.st_uid != os.geteuid():
                raise OSError(f"{part} belongs to another account")
            if info.st_mode & 0o077:
                os.fchmod(fd, 0o700)
        name = parts[-1]
        try:
            leaf = os.open(name, create, 0o600, dir_fd=fd)
        except FileExistsError:
            try:
                existing = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
            except OSError as exc:
                raise _MovedStateConflictError(rel) from exc
            with os.fdopen(existing, "rb") as handle:
                same = _hook_store_entry_is_account_private(name, os.fstat(handle.fileno())) and (
                    handle.read(len(data) + 1) == data
                )
            if same:
                return False
            raise _MovedStateConflictError(rel) from None
        try:
            with os.fdopen(leaf, "wb") as handle:
                handle.write(data)
        except OSError:
            os.unlink(name, dir_fd=fd)
            raise
        return True
    finally:
        os.close(fd)


_MOVED_ACTIVE_STATE = "active_connector.json"
_MOVED_ACTIVE_STATE_MAX_BYTES = 64 * 1024


def _torn_down_connectors(old_dir: str) -> set[str]:
    """The connectors the old data_dir marks as torn down: inactive in its roster and not active in it.

    Only a readable roster of the current (version 3) form that this account
    owns counts; anything else names none.
    """
    from defenseclaw.file_permissions import open_regular_file_no_follow

    path = os.path.join(old_dir, _MOVED_ACTIVE_STATE)
    try:
        info = os.lstat(path)
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_size > _MOVED_ACTIVE_STATE_MAX_BYTES
            or not _state_entry_is_account_owned(path, info)
        ):
            return set()
        with os.fdopen(open_regular_file_no_follow(path, expected_stat=info), "rb") as handle:
            state = json.loads(handle.read(_MOVED_ACTIVE_STATE_MAX_BYTES + 1))
    except (OSError, ValueError):
        return set()
    if not isinstance(state, dict) or state.get("version") != 3:
        return set()
    active, inactive = state.get("names", []), state.get("inactive_names", [])
    if not isinstance(active, list) or not isinstance(inactive, list):
        return set()
    if not all(isinstance(name, str) for name in (*active, *inactive)):
        return set()
    return {normalize_connector(name) for name in inactive} - {normalize_connector(name) for name in active}


def _lock_without_torn_down_connectors(old_dir: str, data: bytes) -> bytes:
    """The hook contract lock *data* without the entries of connectors the old data_dir tore down.

    The gateway drops a connector entry from the lock when the connector is torn
    down. A lock written before the teardown of a connector did the same still
    lists it, with the mark of the teardown in the roster of the old folder only.
    Carried as it was, the lock would list a peer the new folder has no mark for,
    and the next setup of another connector would be refused ("contract lock peer
    is not inactive", GAP-0941). A lock that names no such connector, or that is
    not a lock this code reads, is carried byte for byte.
    """
    torn_down = _torn_down_connectors(old_dir)
    if not torn_down:
        return data
    try:
        lock = json.loads(data)
    except ValueError:
        return data
    entries = lock.get("connectors") if isinstance(lock, dict) else None
    if not isinstance(entries, dict):
        return data
    kept = {name: entry for name, entry in entries.items() if normalize_connector(str(name)) not in torn_down}
    if len(kept) == len(entries):
        return data
    lock["connectors"] = kept
    if not kept:
        lock.pop("shared_hook_script_digests", None)
    return (json.dumps(lock, indent=2) + "\n").encode("utf-8")


def _carry_connector_seals(old_dir: str, new_dir: str) -> list[str]:
    """Copy the hook contract lock and the connector backups the new data_dir lacks.

    The same rules as :func:`_carry_connector_records`: nothing the new folder
    already has is replaced, the old folder is left as it is, an
    administrator copies nothing, and the source is opened without following
    links. A file another account could have written is refused, and every
    copy is private to this account whatever the source mode or ACL was.
    """
    from defenseclaw.file_permissions import open_regular_file_no_follow

    if config_module._is_admin_process() or not old_dir or not new_dir:
        return []
    try:
        if os.path.samefile(old_dir, new_dir):
            return []
    except OSError:
        if os.path.abspath(old_dir) == os.path.abspath(new_dir):
            return []
    try:
        if not _hook_store_entry_is_account_private(old_dir, os.lstat(old_dir)):
            raise OSError("not account-private")
    except FileNotFoundError:
        return []
    except OSError:
        return [
            "warning: the hook contract lock and connector backups could not be carried to the new "
            "data_dir; if the gateway skips a connector at start, run: defenseclaw setup <connector> --yes"
        ]
    sources, refused = _moved_state_sources(old_dir)
    carried: list[str] = []
    differs: list[str] = []
    for rel, info in sources:
        try:
            with os.fdopen(open_regular_file_no_follow(os.path.join(old_dir, rel), expected_stat=info), "rb") as handle:
                data = handle.read(_MOVED_STATE_MAX_FILE_BYTES + 1)
            if len(data) > _MOVED_STATE_MAX_FILE_BYTES:
                raise OSError("file is too large")
            if rel == _MOVED_DATA_DIR_LOCK:
                data = _lock_without_torn_down_connectors(old_dir, data)
            if _store_moved_state_file(new_dir, rel, data):
                carried.append(rel)
        except _MovedStateConflictError:
            differs.append(rel)
        except OSError:
            refused.append(rel)
    notes = []
    if carried:
        backups = sum(1 for rel in carried if rel != _MOVED_DATA_DIR_LOCK)
        parts = ([_MOVED_DATA_DIR_LOCK] if _MOVED_DATA_DIR_LOCK in carried else []) + (
            [f"{backups} connector backup file{'s' if backups != 1 else ''}"] if backups else []
        )
        notes.append("Copied the connector seals to the new data_dir: " + ", ".join(parts) + ".")
    repair = "if the gateway skips a connector at start, run: defenseclaw setup <connector> --yes"
    if differs:
        notes.append(
            f"warning: {new_dir} already has connector state that differs from the old data_dir's, "
            "is not a plain file, or is open to other accounts; it was kept as it is "
            f"({', '.join(sorted(set(differs)))}); {repair}"
        )
    if refused:
        notes.append(
            f"warning: some connector state was not copied to {new_dir} ({', '.join(sorted(set(refused)))}); {repair}"
        )
    return notes


def _create_moved_audit_store(cfg) -> list[str]:
    """Create the audit store of a new data_dir the way a first run does.

    A store the gateway creates on its first start gets the gateway's own
    protected descriptor, which on Windows names BUILTIN Administrators;
    doctor refuses that for audit.db, while the store a first run creates
    keeps only this account and SYSTEM (rel-1-0-6 GAP-0801). A store that
    already exists, or that config keeps outside the data_dir, is left alone.
    """
    audit_db = str(getattr(cfg, "audit_db", "") or "")
    data_dir = str(getattr(cfg, "data_dir", "") or "")
    if not audit_db or not data_dir or config_module._is_admin_process() or os.path.lexists(audit_db):
        return []
    if os.path.normcase(os.path.dirname(os.path.abspath(audit_db))) != os.path.normcase(os.path.abspath(data_dir)):
        return []
    from defenseclaw.db import Store
    from defenseclaw.file_permissions import make_private_directory

    try:
        make_private_directory(data_dir)
        store = Store(audit_db)
        try:
            store.init()
        finally:
            store.close()
    except Exception as exc:  # noqa: BLE001 - the change is committed; the gateway creates the store if this cannot
        return [f"warning: the audit store was not created in {data_dir} ({exc}); the gateway creates it at start."]
    return []


def _seed_moved_data_dir(changes: list, old_data_dir: str = "") -> list[str]:
    """Seed the rule packs, Rego policies and connector records under a new data_dir.

    The gateway loads its default rule pack from <policy_dir>/guardrail, and
    an omitted policy_dir is under data_dir, so after config set data_dir it
    refused to start until init had seeded the new folder (GAP-2126). Packs
    already there are kept. The connector records the gateway reads at start
    come along from ``old_data_dir`` (GAP-0287).
    """
    if not any(getattr(change, "path", "") == "data_dir" for change in changes):
        return []
    try:
        cfg = config_module.load()
    except Exception:  # noqa: BLE001 - the change is committed; seeding is best effort
        return []
    new_data_dir = str(cfg.data_dir or "")
    if old_data_dir:
        # A config.yaml written before data_dir was stored clean can hold ``~/`` or a ``..``; the folder
        # the records were written in is the clean spelling the gateway used (GAP-0939).
        old_data_dir = config_module.clean_data_dir(old_data_dir, os.fspath(config_module.default_data_path()))
    notes = _carry_connector_records(old_data_dir, new_data_dir)
    from defenseclaw.commands.cmd_uninstall import record_digests_for_move

    notes.extend(config_module.remember_previous_store(old_data_dir, record_digests_for_move(old_data_dir)))
    if not cfg.guardrail.secure_client_hook_fail_modes():
        notes.extend(_carry_hook_credentials(
            old_data_dir, new_data_dir,
            [name for name in cfg.active_connectors() if cfg.guardrail.effective_enabled(name)],
        ))
        notes.extend(_carry_connector_seals(old_data_dir, new_data_dir))
        notes.extend(_create_moved_audit_store(cfg))
    return notes + _seed_moved_policies(cfg)


def _seed_moved_policies(cfg) -> list[str]:
    policy_dir = str(cfg.policy_dir or "")
    if not policy_dir or os.path.isdir(os.path.join(policy_dir, "guardrail", "default")):
        return []
    from defenseclaw import bootstrap
    from defenseclaw.file_permissions import make_private_directory

    report = bootstrap.BootstrapReport(data_dir=cfg.data_dir)
    for folder in (cfg.data_dir, policy_dir):
        try:
            make_private_directory(folder)
        except OSError as exc:
            report.errors.append(f"mkdir {folder}: {exc}")
    if not report.errors:
        bootstrap._seed_rego(cfg, report)
        bootstrap._seed_guardrail_profiles(policy_dir, report)
    if report.errors or not os.path.isdir(os.path.join(policy_dir, "guardrail", "default")):
        detail = "; ".join(report.errors) or "no bundled rule packs"
        return [
            f"warning: the rule packs were not written to {policy_dir} ({detail}); the gateway cannot "
            "start from the new data_dir until they are: defenseclaw init --non-interactive --yes"
        ]
    return [f"Seeded the rule packs and Rego policies in {policy_dir} for the new data_dir."]


def _write_config_change(
    app: AppContext, changes: list, expect_sha256: str | None, verb: str,
    *, check_candidate=None,
) -> bool:
    """Apply the changes in one write through the writer; False when they changed nothing."""
    from defenseclaw import config_writer

    path = str(config_module.config_path())
    key = ", ".join(getattr(change, "path", "") for change in changes)
    before_cfg = app.cfg
    if any(getattr(change, "path", "") == "gateway.token_env" for change in changes):
        from defenseclaw.logger import keep_running_gateway_token

        # The top-level `config` command skips the normal config load, so
        # app.cfg is normally None. Capture the old token before the writer
        # changes token_env; loading only afterward selects the new token.
        try:
            before_cfg = app.cfg if app.cfg is not None else config_module.load()
            keep_running_gateway_token(
                getattr(app, "logger", None), before_cfg.data_dir, before_cfg.gateway.resolved_token(), ""
            )
        except (yaml.YAMLError, V8ConfigError, config_module.ConfigVersionError, ValueError, OSError) as exc:
            raise click.ClickException(f"config.yaml was not changed: {exc}") from exc
    if before_cfg is None:
        try:
            before_cfg = config_module.load()
        except Exception:  # noqa: BLE001 - the writer reports an unreadable config
            before_cfg = None
    try:
        result = config_writer.apply(
            changes,
            config_writer.current_actor(config_writer.ACTOR_PREFIX_CLI),
            f"defenseclaw config {verb}",
            expect_sha256,
            path=path,
            check_candidate=check_candidate,
        )
    except config_writer.ManagedConfigWriteError as exc:
        from defenseclaw.enforce.asset_lists import audit_managed_config_refusal

        audit_managed_config_refusal(key or "config", f"config {verb}")
        click.echo(f"error: {exc}", err=True)
        raise SystemExit(MANAGED_EXIT_CODE) from exc
    except config_writer.ConfigConflictError as exc:
        raise click.ClickException("config.yaml changed since --expect-sha256 was read; read it again") from exc
    except yaml.YAMLError as exc:
        try:
            syntax = _yaml_syntax_detail(Path(config_module.config_path()).read_bytes())
        except OSError:
            syntax = None
        detail = syntax or "invalid YAML; run defenseclaw config validate to see the line"
        raise click.ClickException(f"config.yaml was not changed: {detail}") from exc
    except (config_writer.ConfigWriteError, V8ConfigError, ValueError, OSError) as exc:
        value = changes[0].value if len(changes) == 1 else None
        detail = config_writer.plain_error(exc, value=value, directory=os.path.dirname(path))
        raise click.ClickException(f"config.yaml was not changed: {detail}") from exc
    if not result.changed:
        if verb != "unset":
            click.echo(f"{key} already has that value (generation {result.generation}).")
        for note in _shadowed_hilt_notes(changes):
            click.echo(note)
        return False
    changed_key = ", ".join(result.changed) if verb == "unset" else key
    click.echo(
        f"{verb.capitalize()} {changed_key} "
        f"(config generation {result.generation}, sha256 {result.sha256[:12]})."
    )
    from defenseclaw.gateway import local_policy_digest

    cfg = app.cfg if app.cfg is not None else config_module.load()
    digest = local_policy_digest(cfg, timeout=20)
    if digest:
        click.echo(f"Effective policy digest: {digest['effective_digest']}")
    for note in _shadowed_mode_notes(changes):
        click.echo(note)
    for note in _shadowed_hilt_notes(changes):
        click.echo(note)
    for note in _unloaded_signature_pack_notes(cfg):
        click.echo(note)
    for note in _custom_pack_registration_notes(changes):
        click.echo(note)
    for note in _seed_moved_data_dir(changes, str(getattr(before_cfg, "data_dir", "") or "")):
        click.echo(note, err=note.startswith("warning:"))
    pending = result.restart_required
    classifier = _routing_enabled_applies_on_reload(pending, result.changed, path)
    if classifier:
        click.echo(
            "routing.enabled applies on reload: the gateway reads it without a restart "
            f"with the {classifier} classifier."
        )
        pending = [key for key in pending if key != "routing.enabled"]
    if pending:
        click.echo(f"Restart the gateway to apply {', '.join(pending)}: defenseclaw-gateway restart")
    for note in _refresh_stopped_gateway_hooks(before_cfg):
        click.echo(note, err=note.startswith("warning:"))
    from defenseclaw.commands._audit_notice import saved_change_audit
    from defenseclaw.logger import Logger

    # Listener settings take effect on restart. Send this write's audit fact
    # to the listener that was running before the save, using its credentials.
    logger = getattr(app, "logger", None) or Logger.from_config(before_cfg or cfg)
    if any(key in result.changed for key in ("gateway", "gateway.api_port", "gateway.api_bind", "gateway.token_env")):
        # More than one edit may precede restart. Failure to reach the last
        # configured endpoint does not prove the old gateway has stopped.
        audit = saved_change_audit(logger, unavailable_warning=(
            "Config saved, but the CLI audit endpoint could not be reached. Run: defenseclaw-gateway restart."
        ))
    else:
        audit = saved_change_audit(logger)
    from defenseclaw.logger import CanonicalObservabilityError

    try:
        audit.log_config_change(
            f"config-{verb}", f"{key}=" + ("(unset)" if verb == "unset" else "(set)")
        )
    except CanonicalObservabilityError as exc:
        # The change is saved; only the gateway's audit ack is missing, so
        # the command succeeded and says so, as guardrail use-pack does
        # (GAP-1366).
        ux.echo(f"  ⚠ Change saved, but the gateway did not confirm the audit event ({exc}).", err=True)
    return True


# Connectors `defenseclaw-gateway connector reconcile` can re-render
# without the gateway (internal/cli/connector_cmd.go runConnectorReconcile).
_RECONCILE_CONNECTORS = frozenset(
    {"amp", "antigravity", "claudecode", "codex", "copilot", "cursor", "devin", "hermes", "kiro", "opencode"}
)


def _changed_hook_fail_modes(before: object, after: object) -> list[tuple[str, str]]:
    """The guarded connectors whose effective hook fail mode a write changed, with the new mode."""
    try:
        guardrail = after.guardrail
        if not guardrail.enabled:
            return []
        names = list(after.active_connectors())
    except Exception:  # noqa: BLE001 - a config without a roster renders no hooks
        return []
    if before is None:
        return []
    from defenseclaw.fail_mode import upstream_fail_open

    changed = []
    for name in names:
        # Under Secure Client the Antigravity, Copilot and Hermes hooks fail
        # open upstream whatever the config says, so a fail-mode write changes
        # nothing there (GAP-0027). Everywhere else they follow it.
        if upstream_fail_open(after, name):
            continue
        try:
            if hasattr(guardrail, "effective_enabled") and not guardrail.effective_enabled(name):
                continue
            new = guardrail.effective_hook_fail_mode(name)
            if before.guardrail.effective_hook_fail_mode(name) != new:
                changed.append((name, new))
        except Exception:  # noqa: BLE001
            continue
    return changed


def _refresh_stopped_gateway_hooks(before: object) -> list[str]:
    """Re-render the hooks whose fail mode the write changed while the gateway is stopped.

    The hooks bake the fail mode, and only a running gateway re-renders them
    on a config change (Sidecar.refreshHookGuardPolicies) or at its start.
    With the gateway stopped, ``config unset guardrail.hook_fail_mode`` said
    closed while every hook still failed open until the next start
    (GAP-0009), and ``config set`` printed nothing about it (GAP-0006). The
    same reconcile `guardrail fail-mode` runs re-renders them now; a
    connector it cannot reach gets a note instead.
    """
    try:
        after = config_module.load()
    except Exception:  # noqa: BLE001 - the write is committed; reporting is best effort
        return []
    if str(getattr(after, "deployment_mode", "") or "").strip() == "managed_enterprise":
        return []  # the enterprise guardian owns managed hooks
    changed = _changed_hook_fail_modes(before, after)
    if not changed:
        return []
    from defenseclaw.process_liveness import pid_file_alive

    if pid_file_alive(gateway_pid_path(after.data_dir)):
        return []  # the running gateway re-renders them from this config generation
    from defenseclaw.fail_mode import fail_mode_transaction_lock, reconcile_connector_registration

    notes: list[str] = []
    refreshed: list[str] = []
    with fail_mode_transaction_lock(after):
        for name, mode in changed:
            if normalize_connector(name) in {"openclaw", "zeptoclaw"}:
                notes.append(
                    f"{name} PATH shims read the saved fail-{mode} mode when they run; "
                    "their installed fallback is refreshed at the next gateway start."
                )
                continue
            if name not in _RECONCILE_CONNECTORS:
                notes.append(
                    f"warning: {name} hooks keep their previous fail mode until the next "
                    f"defenseclaw-gateway start (wanted fail-{mode})."
                )
                continue
            try:
                reconcile_connector_registration(after, name)
            except (OSError, RuntimeError) as exc:
                notes.append(
                    f"warning: {name} hooks could not be re-rendered with the gateway stopped ({exc}); "
                    f"they keep their previous fail mode until defenseclaw-gateway start (wanted fail-{mode})."
                )
                continue
            refreshed.append(f"{name} fail-{mode}")
    if refreshed:
        notes.insert(0, "Gateway stopped: re-rendered the hooks now (" + ", ".join(refreshed) + ").")
    return notes


def _guarded_connector_modes(app: AppContext) -> dict[str, str]:
    """Active connector -> its mode, read before a change."""
    try:
        from defenseclaw import policy_catalog

        cfg = app.cfg if app.cfg is not None else config_module.load()
        return {
            str(c): policy_catalog.mode_label(cfg.guardrail.effective_mode(str(c))) for c in cfg.active_connectors()
        }
    except Exception:  # noqa: BLE001 - the roster note is best effort
        return {}


def _left_roster_notes(parsed: list, before: dict[str, str]) -> list[str]:
    """Say so when ``config unset guardrail.connectors.<C>`` dropped a guarded connector (GAP-1021).

    The whole entry is the connector's place in the roster: the gateway tears
    its hooks down and stops guarding it, which a typo for
    ``guardrail.connectors.<C>.mode`` must not leave unsaid.
    """
    try:
        after = set(str(c) for c in config_module.load().active_connectors())
    except Exception:  # noqa: BLE001
        return []
    from defenseclaw.commands.cmd_guardrail import _connector_label
    from defenseclaw.hook_integrity import setup_command

    notes = []
    for _key, parts in parsed:
        if len(parts) != 3 or parts[:2] != ["guardrail", "connectors"]:
            continue
        name = str(parts[2])
        if name not in before or name in after:
            continue
        label = _connector_label(name)
        notes.append(
            f"{label} left the guardrail roster: DefenseClaw no longer guards {label} and removes its hooks. "
            f"To guard it again run: {setup_command(name)} --mode {before[name]}. To pause it on purpose use "
            f"defenseclaw guardrail disable --connector {name}; to change one setting, name it "
            f"(for example guardrail.connectors.{name}.mode)."
        )
    return notes


def _refuse_config_version(parts: list) -> None:
    """config_version names the schema the file is written in; only the
    migration changes it. Relabelling a version 9 file as 8 made the next
    migration back it up as the 0.8.x original (config.yaml.v8.bak)."""
    if parts and parts[0] == "config_version":
        raise click.ClickException(
            "config_version is set by the migration ('defenseclaw migrate'), not by config set or unset; "
            "config.yaml was not changed."
        )


@config_cmd.command("set")
@click.argument("key")
@click.argument("value")
@click.option("--json", "as_json", is_flag=True, help="Parse VALUE as JSON instead of a YAML scalar.")
@click.option("--expect-sha256", default=None, help="Refuse the change unless config.yaml still has this sha256.")
@pass_ctx
def config_set(app: AppContext, key: str, value: str, as_json: bool, expect_sha256: str | None) -> None:
    """Set one configuration value through the config writer.

    KEY is a dotted path with [i] list indexes, for example
    guardrail.block_at or asset_policy.skill.denied[0].name. VALUE is a YAML
    scalar (true, 3, 3.5, HIGH, off: only true and false are booleans) or, with
    --json, any JSON value. The change is
    validated before it is written; on a managed device it is refused (exit 3).
    """
    from defenseclaw.config_writer import Change, parse_path

    if any(ord(char) < 32 and char not in "\t\r\n" for char in value):
        raise click.ClickException(f"config.yaml was not changed: {key} contains a control character")
    try:
        parts = list(parse_path(key))
        parsed = json.loads(value) if as_json else load_config_value(value)
    except (ValueError, yaml.YAMLError) as exc:
        raise click.UsageError(str(exc)) from exc
    _refuse_config_version(parts)
    _refuse_retired_scanner_key(key, parts)
    if parts[:2] == ["openshell", "middleware"] or (
        parts == ["openshell"] and isinstance(parsed, dict) and "middleware" in parsed
    ):
        raise click.ClickException(
            "openshell.middleware was retired because it had no effect; remove it from config.yaml. "
            "Existing 1.0.x files with the key still load through 1.0.x. config.yaml was not changed."
        )
    if (
        len(parts) == 4
        and parts[:2] == ["registries", "sources"]
        and isinstance(parts[2], int)
        and parts[3] == "auto_sync"
    ):
        from defenseclaw.config_writer import machine_managed_standalone

        if not machine_managed_standalone():
            raise click.ClickException(
                f"{key} was retired in config_version 9; config.yaml was not changed."
            )
    if value == "" and not as_json:
        raise click.ClickException(
            f"an empty value does not set {key}; use defenseclaw config unset {key}"
        )
    if parts == ["data_dir"] and isinstance(parsed, str) and parsed.strip():
        # One clean absolute spelling, stored once: the move, the records, the approvals and the
        # seals all name this folder, so a later move and uninstall find them (GAP-0939).
        parsed = config_module.clean_data_dir(parsed, os.fspath(config_module.default_data_path()))
    from defenseclaw.config_writer import machine_managed_standalone

    if (
        not machine_managed_standalone()
        and not os.path.lexists(config_module.config_path())
        and not os.path.lexists(config_module.default_data_path())
    ):
        # status and doctor say DefenseClaw is not initialized; a set must not
        # create a data folder and a config the account never initialized
        # (GAP-2380). A data folder that exists (an edge node, say) is not that.
        # A managed device keeps its refused write (exit 3).
        raise click.ClickException(f"{config_module.not_initialized_error()} config.yaml was not changed.")
    check_candidate = _connector_roster_check([parts])
    _write_config_change(app, [Change(key, parsed)], expect_sha256, "set", check_candidate=check_candidate)


def _selects_connectors(parts: list) -> bool:
    """True for a key that can change which connectors share the gateway process."""
    return (
        parts in (["guardrail"], ["claw"], ["guardrail", "connector"], ["claw", "mode"])
        or parts[:2] == ["guardrail", "connectors"]
    )


def _connector_roster_check(parts_list: list[list]):
    """The final-file check for a set or unset that can change the process.

    One rule for every selection key (guardrail.connector, claw.mode, an entry
    under guardrail.connectors, or a whole map) and for guardrail.enabled
    turning on: judge the written file, not the key. The guardrail enable
    commands pass the same check to ``Config.save``.
    """
    if any(_selects_connectors(parts) for parts in parts_list):
        return check_guardrail_connector_roster
    if any(parts == ["guardrail", "enabled"] for parts in parts_list):
        return _check_roster_when_guardrail_on
    return None


def _check_roster_when_guardrail_on(path: str, candidate: bytes) -> None:
    """Turning the guardrail on activates whatever roster the file already holds.

    Judged only when the final file has it on, so switching it off or unsetting
    it (default off) is never refused for a roster that was already there.
    """
    if guardrail_enabled(candidate):
        check_guardrail_connector_roster(path, candidate)


def _refuse_retired_scanner_key(key: str, parts: list) -> None:
    """A load ignores the scanner keys no scan read (GAP-0295, GAP-0301), so
    setting one must fail instead of writing a value that does nothing."""
    from defenseclaw.observability.v8_config import _RETIRED_SCANNER_KEYS

    if any(tuple(parts[: len(retired)]) == retired for retired in _RETIRED_SCANNER_KEYS):
        raise click.ClickException(
            f"{key} is not a configuration key: it was removed because no scan read it; "
            "config.yaml was not changed."
        )


@config_cmd.command("unset")
@click.argument("keys", nargs=-1, required=True)
@click.option("--expect-sha256", default=None, help="Refuse the change unless config.yaml still has this sha256.")
@pass_ctx
def config_unset(app: AppContext, keys: tuple[str, ...], expect_sha256: str | None) -> None:
    """Remove configuration keys (their defaults apply again).

    Several KEYs are removed in one validated write, so a pair that depends on
    each other, such as openshell.admin.required_pack and
    openshell.admin.required_pack_digest, can go together.
    """
    from defenseclaw.config_writer import Change, parse_path

    try:
        parsed = [(key, list(parse_path(key))) for key in keys]
    except ValueError as exc:
        raise click.UsageError(str(exc)) from exc
    for _key, parts in parsed:
        _refuse_config_version(parts)
    # Validate every path before the writer runs so a valid path cannot hide a
    # typo. A key config.yaml lists is valid without the resolved view, and a
    # file that does not parse is left to the writer, which names the line.
    written = _written_config()
    for key, parts in parsed:
        if written is None or _lookup(written, parts)[0]:
            continue
        view = _key_view(app, parts)
        if not _admission_layer_key(parts) and not _lookup(view, parts)[0] and not _unlisted_entry_key(parts):
            if _is_destination_key(parts):
                raise click.ClickException(f"{_destination_not_set(key, parts, view)} config.yaml was not changed.")
            raise click.ClickException(f"{key} is not a configuration key; config.yaml was not changed.")
    roster = _guarded_connector_modes(app)
    changes = [
        Change(
            key, unset=True, prune_empty_to=_roster_entry_prune_scope(parts, written, app) or _unset_prune_scope(parts)
        )
        for key, parts in parsed
    ]
    check_candidate = _connector_roster_check([parts for _key, parts in parsed])
    if _write_config_change(app, changes, expect_sha256, "unset", check_candidate=check_candidate):
        for note in _left_roster_notes(parsed, roster):
            click.echo(note)
        return
    if len(keys) == 1:
        click.echo(f"{keys[0]} is not set in config.yaml; its default already applies.")
    else:
        click.echo(f"{', '.join(keys)} are not set in config.yaml; their defaults already apply.")


@config_cmd.command("migrate")
@click.option("--dry-run", is_flag=True, help="Show what would move; write nothing.")
@click.option("--ack", is_flag=True, help="Mark migration-v9.json as read so doctor stops reporting it.")
@click.option("--json", "as_json", is_flag=True, help="Print the migration result as JSON.")
def config_migrate(dry_run: bool, ack: bool, as_json: bool) -> None:
    """Migrate config.yaml to config_version 10 (or acknowledge the 9 migration).

    8 -> 9 moves the admission policy in policies/rego/data.json, the
    *_actions keys, rule_pack_dir, the v8 scanner keys, update_check, a
    leftover privacy section and the operator block/allow entries of
    audit.db into config.yaml; it keeps config.yaml.v8.bak and writes
    migration-v9.json. 9 -> 10 moves openshell to sandbox; it keeps
    config.yaml.v9.bak and writes migration-v10.json.
    """
    from defenseclaw.config_inspect import migrate_config_v9, migrate_config_v10

    if dry_run and ack:
        # --ack writes migration-v9.json, and --dry-run writes nothing (GAP-0627).
        raise click.UsageError("--dry-run writes nothing and --ack marks migration-v9.json as read: use one of them")
    path = str(config_module.config_path())
    try:
        if ack:
            result = migrate_config_v9(config_path=path, ack=True)
        else:
            result = migrate_config_v10(config_path=path, dry_run=dry_run)
    except ConfigInspectError as exc:
        raise click.ClickException(str(exc)) from exc
    if ack:
        click.echo(result.get("message") or "Marked the config_version 9 migration record as read.")
        return
    if as_json:
        click.echo(json.dumps(result, indent=2))
        return
    record = result.get("record") or {}
    prior = result.get("prior_record") or {}
    if not prior and record.get("from_version") == record.get("to_version"):
        click.echo(f"config.yaml is already config_version {record.get('to_version')}; nothing to migrate.")
        return
    verb = "Would move" if dry_run else "Moved"
    if prior:
        click.echo(
            f"{verb} {len(prior.get('moved') or [])} values into config.yaml (config_version 9); "
            f"{len(prior.get('conflicts') or [])} conflicts."
        )
        for move in prior.get("moved") or []:
            click.echo(f"  {move.get('from')} -> {move.get('to')}")
        for conflict in prior.get("conflicts") or []:
            click.echo(f"  conflict {conflict.get('to')}: kept {conflict.get('kept')}, dropped {conflict.get('lost')}")
        for note in prior.get("notes") or []:
            click.echo(f"  note: {note}")
        for lost in prior.get("unenforced_rego_data") or []:
            click.echo(f"  WARNING: {lost}")
    if record.get("to_version") == 10:
        click.echo(f"{verb} {len(record.get('moved') or [])} sandbox keys (config_version 10).")
        for move in record.get("moved") or []:
            click.echo(f"  {move.get('from')} -> {move.get('to')}")
        return
    click.echo(
        f"{verb} {len(record.get('moved') or [])} values into config.yaml; "
        f"{len(record.get('conflicts') or [])} conflicts."
    )
    for move in record.get("moved") or []:
        click.echo(f"  {move.get('from')} -> {move.get('to')}")
    for conflict in record.get("conflicts") or []:
        click.echo(f"  conflict {conflict.get('to')}: kept {conflict.get('kept')}, dropped {conflict.get('lost')}")
    for note in record.get("notes") or []:
        click.echo(f"  note: {note}")
    for lost in record.get("unenforced_rego_data") or []:
        click.echo(f"  WARNING: {lost}")


_LIFECYCLE_FIELDS = ("install", "file", "runtime")


def _admission_lifecycle_field(data: object, parts: list) -> tuple[bool, object]:
    """One lifecycle field (install, file, runtime) of an admission action
    *data* writes as a shorthand such as ``quarantine`` (GAP-0103)."""
    if len(parts) < 4 or parts[0] != "admission" or parts[-1] not in _LIFECYCLE_FIELDS:
        return False, None
    found, label = _lookup(data, parts[:-1])
    if not found or not isinstance(label, str):
        return False, None
    from defenseclaw.enforce.admission import _SHORTHANDS

    action = _SHORTHANDS.get(label.strip().lower())
    if action is None:
        return False, None
    return True, getattr(action[0], parts[-1])


def _lookup(data: object, parts: list[str]) -> tuple[bool, object]:
    """Follow a dotted path through dicts and list indexes."""
    value = data
    for part in parts:
        if isinstance(value, dict) and part in value:
            value = value[part]
        elif isinstance(value, list) and isinstance(part, int) and 0 <= part < len(value):
            value = value[part]
        elif isinstance(value, list) and isinstance(part, str) and part.isdigit() and int(part) < len(value):
            value = value[int(part)]
        else:
            return False, None
    return True, value


def _schema_default(parts: list) -> tuple[bool, object]:
    """The ``default`` the config schema declares for *parts*, if any."""
    schema = _v8_schema()
    defs = schema.get("$defs") or {}

    def _resolve(node: object) -> object:
        while isinstance(node, dict) and "$ref" in node:
            node = defs.get(str(node["$ref"]).rsplit("/", 1)[-1])
        return node

    node: object = schema
    for part in parts:
        node = _resolve(node)
        properties = node.get("properties") if isinstance(node, dict) else None
        if not isinstance(part, str) or not isinstance(properties, dict) or part not in properties:
            return False, None
        node = properties[part]
        # A retired key has no default that applies: 1.0 reads none of them
        # (GAP-1745), so get keeps saying it is not set.
        if isinstance(node, dict) and node.get("deprecated") is True:
            return False, None
    node = _resolve(node)
    if isinstance(node, dict) and node.get("deprecated") is True:
        return False, None
    if isinstance(node, dict) and "default" in node:
        return True, node["default"]
    return False, None


def _roster_entry_prune_scope(parts: list, written: object, app: AppContext) -> str:
    """``guardrail`` when an unset may also remove the roster entry it empties.

    ``config set guardrail.connectors.<C>.<key>`` on a file whose roster
    comes from ``guardrail.connector`` naming ``<C>`` (no
    ``guardrail.connectors`` map) creates the entry ``<C>``. The roster does
    not change, so undoing that set must not leave ``connectors: {<C>: {}}``
    behind (GAP-0967). The entry stays whenever it is what puts ``<C>`` on
    the roster: the map has other entries, or ``guardrail.connector`` names
    another connector or none (``claw.mode`` alone does not enable Go hook
    scanning, GAP-1953).
    """
    if len(parts) < 4 or parts[:2] != ["guardrail", "connectors"] or not isinstance(parts[2], str):
        return ""
    if not isinstance(written, dict):
        return ""
    connectors = _lookup(written, ["guardrail", "connectors"])[1]
    if not isinstance(connectors, dict) or list(connectors) != [parts[2]]:
        return ""
    from defenseclaw.commands.cmd_guardrail import roster_entry_is_redundant

    try:
        cfg = app.cfg if app.cfg is not None else config_module.load()
    except Exception:  # noqa: BLE001 - keep the entry when the roster cannot be read
        return ""
    return "guardrail" if roster_entry_is_redundant(cfg, parts[2], list(connectors)) else ""


def _unset_prune_scope(parts: list) -> str:
    """The scope ``config unset`` keeps when it removes a key's last child.

    The unset also removes the parent maps it leaves empty, so undoing the
    last edit of a scope restores the file as it was (GAP-0967), up to the
    deepest scope whose emptiness means something: an entry of a named map
    (``guardrail.connectors.codex``, ``guardrail.profiles.p``: present even
    when it is ``{}``) or a map whose schema default is not empty. A top-level
    section left empty goes too (``scanners: {}`` reads as no section), and
    a path through a list is not pruned.
    """
    if any(not isinstance(part, str) for part in parts):
        return ""
    schema = _v8_schema()
    if not schema:
        return ""
    defs = schema.get("$defs") or {}

    def _resolve(node: object) -> object:
        while isinstance(node, dict) and "$ref" in node:
            node = defs.get(str(node["$ref"]).rsplit("/", 1)[-1])
        return node

    keep = 0
    node: object = schema
    for index, part in enumerate(parts[:-1]):
        node = _resolve(node)
        if not isinstance(node, dict):
            break
        properties = node.get("properties") or {}
        if part in properties:
            node = properties[part]
            if (_resolve(node) or {}).get("default") not in (None, {}, []):
                keep = index + 1
        elif isinstance(node.get("additionalProperties"), dict):
            node = node["additionalProperties"]
            keep = index + 1
        else:
            break
    if parts[:2] == ["guardrail", "profiles"] and len(parts) > 4 and parts[3] == "connectors":
        # A profile's connector entry only holds overrides (it puts nothing
        # on the roster), so it goes with its last key, up to the profile
        # (GAP-1894).
        keep = min(keep, 3)
    if keep == 0:
        from defenseclaw.config_writer import PRUNE_TO_TOP

        return PRUNE_TO_TOP
    return ".".join(parts[:keep])


def _unlisted_entry_key(parts: list) -> bool:
    """Whether *parts* is a config_version 9 key under a map entry config.yaml
    does not list, such as guardrail.connectors.codex.block_at or
    guardrail.custom_packs.foo: the resolved view has no entry for that name
    to look the key up in, but the schema declares it."""
    schema = _v8_schema()
    defs = schema.get("$defs") or {}

    def _resolve(node: object) -> object:
        while isinstance(node, dict) and "$ref" in node:
            node = defs.get(str(node["$ref"]).rsplit("/", 1)[-1])
        return node

    def _names_ok(rule: object, name: str) -> bool:
        rule = _resolve(rule)
        if not isinstance(rule, dict):
            return True
        if "enum" in rule and name not in rule["enum"]:
            return False
        if not rule.get("minLength", 0) <= len(name) <= rule.get("maxLength", len(name)):
            return False
        return "pattern" not in rule or re.search(str(rule["pattern"]), name) is not None

    node: object = schema
    removed: object = defs.get("v9SourceConstraints") or {}
    through_entry = False
    for part in parts:
        node = _resolve(node)
        if not isinstance(node, dict) or not isinstance(part, str):
            return False
        removed = removed if isinstance(removed, dict) else {}
        properties = node.get("properties") or {}
        if part in properties:
            node, removed = properties[part], (removed.get("properties") or {}).get(part, {})
        elif isinstance(node.get("additionalProperties"), dict) and _names_ok(node.get("propertyNames"), part):
            node, removed = node["additionalProperties"], removed.get("additionalProperties", {})
            through_entry = True
        else:
            return False
        if removed is False:
            return False
    return through_entry


def _v8_schema() -> dict:
    try:
        from defenseclaw.observability.v8_config import _schema_validator

        return _schema_validator().schema
    except Exception:  # noqa: BLE001 - without the schema, show only what is written.
        return {}


def _v8_sections() -> set[str]:
    """The top-level sections a config_version 9 config.yaml may have. The
    schema also declares the sections version 9 removed (skill_actions,
    privacy, ...), so a version 8 source still reads; they are not offered."""
    schema = _v8_schema()
    removed = ((schema.get("$defs") or {}).get("v9SourceConstraints") or {}).get("properties") or {}
    return {key for key in schema.get("properties") or {} if removed.get(key) is not False}


def _v8_defaults(app: AppContext, *, profiles: bool = True) -> dict:
    """The masked values the CLI runs with, pruned to v8 schema keys.

    They fill the keys config.yaml leaves out, so a fresh install shows
    asset_policy.enabled and the rest (GAP-2171). Without profiles the
    guardrail profiles and their assignments are left out: config.yaml holds
    every one of them, and masking 1,000 of them for a key elsewhere made
    config get several times slower (GAP-0276).
    """
    schema = _v8_schema()
    if not schema:
        return {}
    try:
        cfg = _loaded_config(app, profiles=profiles)
    except Exception:  # noqa: BLE001 - fall back to the built-in defaults.
        cfg = config_module.default_config()
    if not profiles and (cfg.guardrail.profiles or cfg.guardrail.profile_assignments):
        cfg = dataclasses.replace(
            cfg, guardrail=dataclasses.replace(cfg.guardrail, profiles={}, profile_assignments=[])
        )
    defs = schema.get("$defs") or {}

    def _resolve(node: object) -> object:
        while isinstance(node, dict) and "$ref" in node:
            node = defs.get(str(node["$ref"]).rsplit("/", 1)[-1])
        return node

    def _prune(value: object, node: object) -> object:
        node = _resolve(node)
        if not isinstance(value, dict) or not isinstance(node, dict) or "properties" not in node:
            return value
        props = node["properties"]
        return {k: _prune(v, props[k]) for k, v in value.items() if k in props}

    pruned = _prune(_config_to_masked_dict(cfg), schema)
    _show_effective_scanner_settings(pruned)  # type: ignore[arg-type]
    return pruned  # type: ignore[return-value]


def _show_effective_scanner_settings(masked: dict) -> None:
    """Fill the scanner keys a blank value stands for with what the gateway
    runs with (the severity gate and the judge source)."""
    from defenseclaw.enforce.admission import _DEFAULT_FAIL_ON_SEVERITY, _DEFAULT_REVIEW_QUEUE_MIN

    scanners = masked.get("scanners")
    if not isinstance(scanners, dict):
        return
    for name in ("skill_scanner", "mcp_scanner"):
        block = scanners.get(name)
        if not isinstance(block, dict):
            continue
        if not block.get("judge_source"):
            llm = block.get("llm")
            block["judge_source"] = "override" if isinstance(llm, dict) and any(llm.values()) else "inherit"
    skill = scanners.get("skill_scanner")
    if isinstance(skill, dict):
        skill["fail_on_severity"] = skill.get("fail_on_severity") or _DEFAULT_FAIL_ON_SEVERITY
        skill["review_queue_min"] = skill.get("review_queue_min") or _DEFAULT_REVIEW_QUEUE_MIN


def _resolve_defaults(app: AppContext, view: dict, written: dict, *, profiles: bool = True) -> None:
    """Replace the placeholders of admission, update and the hook fail mode with what the gateway runs with.

    The dataclass dump shows an unset admission or update key as null or {}, which
    reads as "no policy". Each asset type shows its resolved policy, and update shows
    the notice and channel it runs with. admission.defaults is shown only when
    config.yaml sets it: it is an optional layer under the three types and has no
    value of its own.
    """
    try:
        cfg = _loaded_config(app, profiles=profiles)
    except Exception:  # noqa: BLE001 - fall back to the built-in defaults.
        cfg = config_module.default_config()
    if isinstance(view.get("admission"), dict):
        layer = written.get("admission") if isinstance(written.get("admission"), dict) else {}
        resolved = {key: value for key, value in layer.items() if key not in _ADMISSION_TYPES}
        for name in _ADMISSION_TYPES:
            resolved[name] = _admission_view(cfg, name)[0]
        view["admission"] = resolved
    if isinstance(view.get("update"), dict):
        view["update"] = _update_view(cfg)[0]
    if isinstance(view.get("guardrail"), dict):
        _resolve_hook_fail_modes(cfg, view["guardrail"], written.get("guardrail"))


def _resolve_hook_fail_modes(cfg: object, guardrail: dict, written: object) -> None:
    """Show the hook fail mode a key config.yaml leaves out as the mode the
    deployment runs, from the resolver that config get, init, doctor and
    status read, never as the model placeholder (GAP-0719)."""
    saved = written if isinstance(written, dict) else {}
    resolver = cfg.guardrail.hook_fail_mode_resolution  # type: ignore[attr-defined]
    if not str(saved.get("hook_fail_mode") or "").strip():
        guardrail["hook_fail_mode"] = resolver("")[0]
    connectors = guardrail.get("connectors")
    for name, entry in (connectors.items() if isinstance(connectors, dict) else ()):
        if isinstance(entry, dict) and not str(entry.get("hook_fail_mode") or "").strip():
            entry["hook_fail_mode"] = resolver(name)[0]


def _merge_defaults(written: dict, defaults: dict) -> dict:
    merged = dict(defaults)
    for key, value in written.items():
        if isinstance(value, dict) and isinstance(merged.get(key), dict):
            merged[key] = _merge_defaults(value, merged[key])
        else:
            merged[key] = value
    return merged


def _show_data(app: AppContext, *, source: bool, effective: bool, provenance: bool) -> dict:
    """Return the masked view 'config show' and 'config get' print."""
    if source and effective:
        raise click.UsageError("--source and --effective are mutually exclusive")
    if source and provenance:
        raise click.UsageError("--provenance annotates the effective view and cannot be combined with --source")

    cfg_path = str(config_module.config_path())
    if not os.path.isfile(cfg_path):
        # No config.yaml yet: show the defaults the CLI would run with.
        if source or effective or provenance:
            raise click.ClickException(f"config.yaml does not exist yet; {config_module.first_run_hint()}")
        defaults = _v8_defaults(app)
        _resolve_defaults(app, defaults, {})
        return defaults
    resolved_only = effective or provenance
    masked: dict = {}
    if not resolved_only:
        try:
            raw = Path(cfg_path).read_bytes()
            masked = dict(load_validate_v8(raw, source_name=cfg_path).masked)
        except OSError as exc:
            raise click.ClickException(f"cannot read configuration source: {exc}") from exc
        except (V8ConfigError, RuntimeError) as exc:
            raise click.ClickException(str(exc)) from exc
        if source:
            return masked
        written = masked
        masked = _merge_defaults(written, _v8_defaults(app))
        _resolve_defaults(app, masked, written)
    try:
        result = inspect_v8_config("effective", config_path=cfg_path)
    except ConfigInspectError as exc:
        raise click.ClickException(str(exc)) from exc
    # Only observability has a canonical resolved plan; every other section is
    # shown as written plus its defaults (GAP-2171).
    masked["observability"] = result.effective or {}
    return masked


def _select_section(data: dict, section: str, *, view: str = "full") -> dict:
    name = section.strip().lower()
    if name in data:
        return {name: data[name]}
    if view == "effective":
        raise click.UsageError("--effective shows only the observability section; drop --effective for other sections")
    if name in _v8_sections():
        if view == "source":
            raise click.ClickException(
                f"config.yaml does not set '{name}'. Drop --source to see the defaults that apply"
            )
        raise click.ClickException(f"section '{name}' is not set in config.yaml and has no defaults")
    available = ", ".join(sorted(key for key in data if not key.startswith("_"))) or "none"
    raise click.UsageError(f"no section '{name}' in this view. Sections: {available}")


def _emit(data: object, fmt: str) -> None:
    if fmt.lower() == "json":
        click.echo(json.dumps(data, indent=2, sort_keys=True))
    else:
        click.echo(yaml.safe_dump(data, sort_keys=True, default_flow_style=False).rstrip())


# ---------------------------------------------------------------------------
# reference
# ---------------------------------------------------------------------------


_ALL_FIELDS_COMMAND = "defenseclaw config reference --format json-schema"

# Build provenance lines of the generated YAML reference; they name repository
# files a user does not have and tell them not to edit what they may copy.
_GENERATOR_HEADER_LINES = ("# GENERATED FILE. DO NOT EDIT.", "# Canonical schema:", "# Generator:")


def _strip_generator_header(rendered: str) -> str:
    lines = rendered.splitlines(keepends=True)
    kept: list[str] = []
    for line in lines[:12]:
        if line.startswith(_GENERATOR_HEADER_LINES):
            continue
        if line.strip() == "#" and kept and kept[-1].strip() == "#":
            continue
        kept.append(line)
    return "".join(kept + lines[12:])


@config_cmd.command("reference")
@click.argument(
    "section",
    type=click.Choice(["observability", "ai_discovery"], case_sensitive=False),
    required=False,
    default="observability",
)
@click.option(
    "--format",
    "fmt",
    type=click.Choice(["yaml", "json-schema", "markdown"], case_sensitive=False),
    default="yaml",
    show_default=True,
    help="Output format.",
)
@click.option(
    "--output",
    type=click.Path(dir_okay=False, path_type=Path),
    default=None,
    help="Write the reference to this file instead of stdout.",
)
def config_reference(section: str, fmt: str, output: Path | None) -> None:
    """Print the configuration reference for this version.

    The yaml and markdown formats cover SECTION. --format json-schema prints
    the schema of every section with each field's allowed values.
    """

    try:
        if fmt.lower() == "json-schema":
            rendered = config_v8_schema()
        elif section.lower() == "ai_discovery":
            rendered = _ai_discovery_reference(fmt.lower(), config_v8_schema())
        else:
            rendered = config_v8_reference(fmt, section=section.lower())
    except ConfigInspectError as exc:
        raise click.ClickException(str(exc)) from exc
    if fmt.lower() == "json-schema":
        schema = json.loads(rendered)

        def describe_block_message(node: object) -> None:
            if isinstance(node, dict):
                for key, child in node.items():
                    if key == "block_message" and isinstance(child, dict):
                        child.setdefault("description", "At most 4096 characters.")
                    describe_block_message(child)
            elif isinstance(node, list):
                for child in node:
                    describe_block_message(child)

        describe_block_message(schema)
        rendered = json.dumps(schema, indent=2)
    if fmt.lower() == "yaml":
        rendered = _strip_generator_header(rendered)

    if output is None:
        click.echo(rendered, nl=not rendered.endswith("\n"))
        return
    try:
        with click.open_file(str(output), mode="w", encoding="utf-8", atomic=True) as stream:
            stream.write(rendered)
    except OSError as exc:
        raise click.ClickException(f"cannot write reference output: {exc}") from exc


def _ai_discovery_reference(fmt: str, raw_schema: str) -> str:
    """Render discovery fields from the gateway's canonical embedded schema."""
    schema = json.loads(raw_schema)
    fields = schema["$defs"]["aiDiscovery"]["properties"]
    if fmt == "markdown":
        lines = ["# ai_discovery", "", "| Field | Type | Default | Description |", "| --- | --- | --- | --- |"]
        for name, field in fields.items():
            kind = field.get("type", "object" if "$ref" in field else "any")
            default = json.dumps(field["default"]) if "default" in field else "—"
            description = str(field.get("description", "")).replace("|", "\\|").replace("\n", " ")
            lines.append(f"| `ai_discovery.{name}` | {kind} | `{default}` | {description} |")
        return "\n".join(lines) + "\n"
    lines = ["# ai_discovery fields from the canonical gateway schema", "ai_discovery:"]
    for name, field in fields.items():
        if "default" in field:
            value = yaml.safe_dump(field["default"], default_flow_style=True).strip().removesuffix("...").strip()
            lines.append(f"  {name}: {value}")
        else:
            lines.append(f"  # {name}: {field.get('type', 'object')} (see --format json-schema)")
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------------------
# path
# ---------------------------------------------------------------------------


@config_cmd.command("path")
@pass_ctx
def config_path(app: AppContext) -> None:
    """Print the filesystem locations DefenseClaw uses."""
    cfg_path = str(config_module.config_path())
    if app.cfg is not None:
        cfg = app.cfg
    elif os.path.isfile(cfg_path):
        cfg = _v8_config_path_view(cfg_path)
    else:
        cfg = config_module.load()
    click.echo()
    rows = [
        ("config file", config_module.config_path()),
        ("data dir", cfg.data_dir),
        ("audit DB", cfg.audit_db),
        ("policy dir", cfg.policy_dir),
        ("plugin dir", cfg.plugin_dir),
        ("quarantine dir", cfg.quarantine_dir),
        ("dotenv", os.path.join(cfg.data_dir, ".env")),
        ("device key", cfg.gateway.device_key_file),
    ]
    # OpenClaw paths matter only when OpenClaw is set up on this host.
    claw_rows = [
        ("OpenClaw config", cfg.claw.config_file),
        ("OpenClaw home", cfg.claw.home_dir),
    ]
    if any(value and os.path.exists(os.path.expanduser(str(value))) for _, value in claw_rows):
        rows.extend(claw_rows)
    label_width = max(len(lbl) for lbl, _ in rows) + 2  # colon plus one space
    for label, value in rows:
        exists = value and os.path.exists(os.path.expanduser(str(value)))
        marker = ux._style("✓", fg="green", bold=True) if exists else ux.dim("·")
        padded = (label + ":").ljust(label_width)
        click.echo(f"  {marker}  {ux._style(padded, fg='bright_black', bold=True)}{value}")
    click.echo()


# ---------------------------------------------------------------------------
# Public helpers (shared with main.py auto-validate)
# ---------------------------------------------------------------------------


class ValidationResult:
    """Plain container so this module has zero Click dependencies at import."""

    def __init__(self) -> None:
        self.path: str = ""
        self.exists: bool = False
        self.parse_error: str = ""
        self.errors: list[str] = []
        self.warnings: list[str] = []
        # The canonical validator did not finish (a busy host); the file was
        # not judged invalid (GAP-1621).
        self.timed_out: bool = False
        # The canonical validator could not run here (a sandbox hides the
        # owner of the gateway's folders); the file was not judged (GAP-1395).
        self.not_checked: str = ""

    @property
    def ok(self) -> bool:
        return not self.parse_error and not self.errors


def validate_config() -> ValidationResult:
    """Parse config, return structured diagnostics (no I/O on success)."""
    res = ValidationResult()
    cfg_path = str(config_module.config_path())
    res.path = cfg_path
    res.exists = os.path.isfile(cfg_path)

    if not res.exists:
        # Missing config is a soft-fail: `init`/`quickstart` will create
        # it. We return ok=True here so the auto-validate hook doesn't
        # block `init` before the file even exists.
        return res

    if _looks_like_v8_config(cfg_path):
        try:
            inspected = inspect_v8_config("validate", config_path=cfg_path)
        except ConfigInspectError as exc:
            cause = exc.__cause__
            if getattr(cause, "code", "") == UNSAFE_PATH_NAMESPACE_VIEW:
                # Not judged: a sandbox hides who owns the gateway's folders,
                # so the canonical validator was not run (GAP-1395).
                res.not_checked = str(cause)
                return res
            res.timed_out = isinstance(exc, ConfigInspectTimeoutError)
            res.errors.append(_v8_failure_detail(cfg_path, exc))
            return res
        if inspected.valid is not True:
            res.errors.append("the configuration validator returned no validity decision")
        res.warnings.extend(inspected.warnings)
        if res.ok:
            res.warnings.extend(_port_layout_warnings())
        if os.name == "nt" and res.ok:
            source = load_masked_v8(_bounded_source(cfg_path) or b"", source_name=cfg_path)
            res.warnings.extend(_per_user_windows_group_warnings(source))
        return res

    if damage := config_module.config_damage_message(cfg_path):
        res.errors.append(damage)
        return res
    # A file that does not parse is not an older schema: name its line, not
    # migrate, which refuses it too (GAP-0240).
    raw = _bounded_source(cfg_path)
    if raw is not None and (syntax := _yaml_syntax_detail(raw)):
        res.errors.append(syntax)
        return res
    res.errors.append(_not_current_message(cfg_path))
    return res


def _port_layout_warnings() -> list[str]:
    """Ports in the config that collide with each other (GAP-0053)."""
    from defenseclaw.bootstrap import port_layout_conflict

    try:
        cfg = config_module.load()
    except Exception:  # noqa: BLE001 - the validator above already judged the file
        return []
    openclaw = int(cfg.gateway.port or 0) if "openclaw" in cfg.active_connectors() else 0
    if conflict := port_layout_conflict(int(cfg.gateway.api_port or 0), int(cfg.guardrail.port or 0), openclaw):
        return [f"gateway.api_port / guardrail.port: {conflict}"]
    return []


def _per_user_windows_group_warnings(source: dict) -> list[str]:
    assignments = ((source.get("guardrail") or {}).get("profile_assignments") or [])
    return [
        f"guardrail.profile_assignments[{index}].match.groups: groups cannot match on a per-user "
        "Windows install; use users or standalone enterprise"
        for index, assignment in enumerate(assignments)
        if (assignment.get("match") or {}).get("groups")
    ]


def _v8_failure_detail(cfg_path: str, exc: ConfigInspectError) -> str:
    """The canonical validator's refusal in plain words, with its line.

    The Go decision stands; this only says it plainly (GAP-1430, GAP-1499):
    the line, the field, the bad enum value and the allowed values, and the
    command to run next, instead of the "candidate field=...; reason=[code]"
    wire record.

    The Go helper reports a failure outside its schema pass (the runtime
    loader's checks, such as sandbox.openshell.binary or a sandbox.egress
    pattern) only as "configuration could not be compiled safely" at "$".
    For those, the Python mirror (``load_validate_v8``, value-free) says
    which field it is and what it takes.
    """

    raw = _bounded_source(cfg_path)
    if exc.field_path == "$" or "configuration violates a semantic v8 constraint" in (exc.reason or ""):
        if raw is None:
            return str(exc)
        syntax = _yaml_syntax_detail(raw)
        if syntax:
            return syntax
        try:
            load_validate_v8(raw, source_name=cfg_path)
        except V8ConfigError as mirror:
            return _plain_v8_issue(raw, mirror.path, f"[{mirror.keyword}] {mirror.corrective_action}")
        except (OSError, RuntimeError, ValueError):
            pass
        return str(exc)
    if exc.field_path and exc.reason:
        return _plain_v8_issue(raw, exc.field_path, exc.reason)
    return str(exc)


def _bounded_source(cfg_path: str) -> bytes | None:
    # Read no more than the canonical validator does: an over-limit source
    # keeps its refusal, and is never read whole.
    try:
        with open(cfg_path, "rb") as stream:
            raw = stream.read(MAX_SOURCE_BYTES + 1)
    except OSError:
        return None
    return None if len(raw) > MAX_SOURCE_BYTES else raw


def _yaml_syntax_detail(raw: bytes) -> str | None:
    """Name the line and the parser's reason for a YAML syntax error."""

    from defenseclaw.observability.v8_config import yaml_error_mark

    try:
        yaml.compose(raw)
    except yaml.YAMLError as exc:
        mark = yaml_error_mark(exc)
        where = f"line {mark.line + 1}, column {mark.column + 1}: " if mark is not None else ""
        problem = str(getattr(exc, "problem", "") or "") or "malformed YAML"
        return (
            f"{where}invalid YAML ({problem}). "
            "Fix that line in config.yaml, then run 'defenseclaw config validate' again"
        )
    except Exception:  # noqa: BLE001 - anything else is the mirror's to explain.
        return None
    return None


_V8_PATH_TOKEN = re.compile(r'\.([^.\[\s]+)|\[(\d+)\]|\["((?:[^"\\]|\\.)*)"\]')
_UNDECLARED_KEY_SUMMARY = "configuration violates the additionalProperties constraint"
_V8_REASON = re.compile(r"^\[(?P<code>[A-Za-z0-9_-]+)\]\s*(?P<text>.*)$", re.S)
_ENV_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_ENV_REFERENCE = re.compile(r"\$\{(?:env:)?([A-Za-z_][A-Za-z0-9_]*)\}")


def _yaml_node_at(raw: bytes | None, field_path: str):
    """The composed YAML node at a ``$.a.b[0]["k"]`` path, or None."""

    if raw is None or not field_path.startswith("$"):
        return None
    try:
        node = yaml.compose(raw)
    except Exception:  # noqa: BLE001 - no position is better than a crash.
        return None
    rest = field_path[1:]
    while rest and node is not None:
        match = _V8_PATH_TOKEN.match(rest)
        if match is None:
            return None
        rest = rest[match.end() :]
        key, index, quoted = match.groups()
        if index is not None:
            if not isinstance(node, yaml.SequenceNode) or int(index) >= len(node.value):
                return None
            node = node.value[int(index)]
            continue
        name = key if key is not None else quoted.replace('\\"', '"')
        if not isinstance(node, yaml.MappingNode):
            return None
        node = next(
            (value for k, value in node.value if isinstance(k, yaml.ScalarNode) and k.value == name),
            None,
        )
    return None if rest else node


def _key_lines(raw: bytes | None, field_path: str) -> list[int]:
    """The 1-based lines of every definition of the last key in ``field_path``."""

    tokens = list(_V8_PATH_TOKEN.finditer(field_path, 1))
    if not field_path.startswith("$") or not tokens or tokens[-1].end() != len(field_path):
        return []
    key, _index, quoted = tokens[-1].groups()
    if key is None and quoted is None:
        return []
    name = key if key is not None else quoted.replace('\\"', '"')
    parent = _yaml_node_at(raw, field_path[: tokens[-1].start()])
    if not isinstance(parent, yaml.MappingNode):
        return []
    return [k.start_mark.line + 1 for k, _ in parent.value if isinstance(k, yaml.ScalarNode) and k.value == name]


def _duplicate_key_line(raw: bytes | None, field_path: str) -> int:
    """The 1-based line of the second definition of the key at ``field_path``, or 0."""

    lines = _key_lines(raw, field_path)
    return lines[1] if len(lines) > 1 else 0


def _key_line(raw: bytes | None, field_path: str) -> int:
    """The 1-based line of the key at ``field_path``, or 0.

    An unknown section's value starts on its first child's line; the key is
    the line to fix (GAP-2235).
    """

    lines = _key_lines(raw, field_path)
    return lines[0] if lines else 0


def _config_version(raw: bytes | None) -> int:
    """The root ``config_version`` of ``raw`` as an integer, or 0."""

    try:
        root = yaml.compose(raw or b"", Loader=config_module.YAML_LOADER)
    except (yaml.YAMLError, RecursionError, OverflowError):
        return 0
    if isinstance(root, yaml.MappingNode):
        for key_node, value_node in root.value:
            if isinstance(key_node, yaml.ScalarNode) and key_node.value == "config_version":
                if isinstance(value_node, yaml.ScalarNode) and value_node.value.strip().isdigit():
                    return int(value_node.value)
    return 0


def _plain_v8_issue(raw: bytes | None, field_path: str, reason: str) -> str:
    path = field_path.split(" (line", 1)[0].strip()
    field = path[2:] if path.startswith("$.") else ("config.yaml" if path == "$" else path)
    node = _yaml_node_at(raw, path)
    line = _key_line(raw, path) or (node.start_mark.line + 1 if node is not None else 0)
    where = f"line {line}: " if line else ""
    match = _V8_REASON.match(reason.strip())
    code, text = (match.group("code"), match.group("text")) if match else ("", reason.strip())
    if code in ("pattern", "config_schema_invalid") and (
        field.endswith(".block_at") or field.endswith(".alert_at")
    ) and "pattern constraint" in text:
        return f"{where}{field} must be one of CRITICAL, HIGH, MEDIUM, LOW"

    if code == "secret_reference_unresolved" and "protected credential" not in text:
        env = ""
        if isinstance(node, yaml.MappingNode):
            # setup writes the reference as a mapping, {env: NAME} (GAP-1442).
            node = next(
                (
                    value
                    for key, value in node.value
                    if isinstance(key, yaml.ScalarNode) and key.value == "env" and isinstance(value, yaml.ScalarNode)
                ),
                None,
            )
        if isinstance(node, yaml.ScalarNode):
            value = node.value.strip()
            reference = _ENV_REFERENCE.fullmatch(value)
            env = reference.group(1) if reference else (value if _ENV_NAME.fullmatch(value) else "")
        needs = env or "an environment variable"
        save = env or "<NAME>"
        return (
            f"{where}{field} needs {needs}, which has no value in the environment or the DefenseClaw "
            f".env file. Save it with: defenseclaw keys set {save}. Until it is set, setup commands "
            "refuse to run, including the one that removes this destination"
        )

    if code == "yaml_duplicate_key":
        # Name the second definition's line, not the first one's value
        # (GAP-2188).
        first = re.search(r"first definition is at line (\d+)", text)
        line = _duplicate_key_line(raw, path)
        if first and line:
            return (
                f"line {line}: {field} appears twice; the first one is at line {first.group(1)}. Merge them into one."
            )

    if code == "config_schema_invalid" and text.startswith(_UNDECLARED_KEY_SUMMARY):
        # The gateway's words for an undeclared key, not the schema keyword
        # (GAP-2235): 'guardrail.mdoe: unknown field (did you mean "mode"?).'
        replacement = retired_key_replacement(field)
        if replacement:
            # A key config_version 9 replaced: say so, not "unknown field".
            fix = (
                "run: defenseclaw migrate"
                if _config_version(raw) == 8
                else f"move it to {replacement}"
            )
            return f"{where}{field} was replaced by {replacement} in config_version 9; {fix}"
        suggestion = re.search(r"suggested field ([^;]+)", text)
        hint = f' (did you mean "{suggestion.group(1).strip()}"?)' if suggestion else ""
        return f"{where}{field}: unknown field{hint}. All fields: {_ALL_FIELDS_COMMAND}"

    if code == "config_schema_invalid" and text.startswith(f"{field} was retired in config_version "):
        return f"{where}{text}"

    if (code == "maxLength" or "maxLength constraint" in text) and isinstance(node, yaml.ScalarNode):
        # The gateway's limit for this field ("a string of at most 512
        # characters"), not one fixed number (GAP-0181).
        limit = re.search(r"at most (\d+) characters", text)
        bound = f"the limit is {limit.group(1)}" if limit else "that is longer than the field allows"
        return f"{where}{field} has {len(node.value)} characters; {bound}. All fields: {_ALL_FIELDS_COMMAND}"

    if code == "additionalProperties" and text.startswith(RETIRED_KEY_ACTION_PREFIX):
        return f"{where}{field} {text[len('this key '):]}"
    from defenseclaw.config_writer import pack_pin_repair

    repair = pack_pin_repair(text)
    if repair:
        return f"{where}{field}: {text}. Re-pin the edited pack: {repair}"


    parts = [
        part.strip()
        for part in text.split("; ")
        if part.strip() and not part.strip().startswith("inspect the canonical v8 schema")
    ]
    allowed = re.search(r"expected one of (\[.*?\])(?:;|$)", text)
    if allowed and isinstance(node, yaml.ScalarNode):
        try:
            # An empty value in the schema's enum means "unset", not a
            # value to type (GAP-0199).
            choices = ", ".join(str(choice) for choice in json.loads(allowed.group(1)) if str(choice) != "")
        except (TypeError, ValueError):
            choices = allowed.group(1)
        value = node.value if len(node.value) <= 60 else node.value[:57] + "..."
        return f'{where}{field} is "{value}"; allowed values: {choices}.'
    detail = "; ".join(parts).rstrip(".") or "is not valid"
    # ``config reference`` (YAML) covers only observability; the JSON schema
    # lists every section and field (GAP-1661).
    suffix = f" All fields: {_ALL_FIELDS_COMMAND}" if code in ("config_schema_invalid", "additionalProperties") else ""
    return f"{where}{field}: {detail}.{suffix}"


def _not_current_message(path: str) -> str:
    """Why a config_version this build does not load is refused: a newer file
    needs an upgrade or rollback, not a migration (as the root preflight says)."""

    try:
        version = config_module.source_config_version(path=path)
    except config_module.ConfigVersionError as exc:
        # An unreadable file is not an older one (GAP-0398).
        return str(exc)
    if version and version > config_module.CURRENT_CONFIG_VERSION:
        return config_module.newer_config_message(version)
    return "This configuration was written by an older DefenseClaw — run 'defenseclaw migrate' first."


def _looks_like_v8_config(path: str) -> bool:
    """Detect a root v8 declaration, once per file version in a process."""
    try:
        stat = os.stat(path)
    except OSError:
        return False
    return _looks_like_v8_config_at(path, stat.st_mtime_ns, stat.st_size)


@functools.lru_cache(maxsize=8)
def _looks_like_v8_config_at(path: str, _mtime_ns: int, _size: int) -> bool:
    """Detect a root v8 declaration without constructing source values.

    ``yaml.compose`` understands valid YAML presentation variants (including
    explicit standard tags) while leaving scalar values unconstructed.  The
    narrow line probe is intentionally retained as a fallback so malformed v8
    input still reaches the canonical Go validator and its actionable errors.
    """

    try:
        with open(path, "rb") as stream:
            raw = stream.read(_MAX_VERSION_PROBE_BYTES)
    except OSError:
        return False
    # The line probe answers yes for the usual file without composing it: a
    # yes from either check is the answer, and composing 1,000 guardrail
    # profiles was a fifth of every config command (GAP-0276).
    if _V8_VERSION_LINE.search(raw.removeprefix(b"\xef\xbb\xbf")) is not None:
        return True
    try:
        root = yaml.compose(raw, Loader=config_module.YAML_LOADER)
    except (yaml.YAMLError, RecursionError, OverflowError):
        root = None
    if isinstance(root, yaml.MappingNode):
        for key_node, value_node in root.value:
            if not isinstance(key_node, yaml.ScalarNode) or key_node.value != "config_version":
                continue
            if isinstance(value_node, yaml.ScalarNode):
                if value_node.value.strip() in ("8", "9", "10"):
                    return True
                if value_node.tag == "tag:yaml.org,2002:int":
                    try:
                        if yaml.safe_load(value_node.value) in (8, 9, 10):
                            return True
                    except yaml.YAMLError:
                        pass
    return False


def _v8_config_path_view(path: str):
    """Build the path-display shape from a masked v8 source.

    ``config path`` is a recovery command and must work while the source does
    not fully load. Only non-secret filesystem fields used by the view are
    projected; observability policy remains owned by the Go compiler.
    """

    try:
        source = load_validate_v8(Path(path).read_bytes(), source_name=path).masked
    except OSError as exc:
        raise click.ClickException(f"cannot read configuration source: {exc}") from exc
    except (V8ConfigError, RuntimeError) as exc:
        raise click.ClickException(str(exc)) from exc

    cfg = config_module.default_config()
    data_dir = str(source.get("data_dir") or cfg.data_dir)
    cfg.data_dir = data_dir
    cfg.audit_db = str(
        ((source.get("observability") or {}).get("local") or {}).get("path") or os.path.join(data_dir, "audit.db")
    )
    cfg.policy_dir = str(source.get("policy_dir") or config_module._default_policy_dir(path, data_dir))
    cfg.plugin_dir = str(source.get("plugin_dir") or os.path.join(data_dir, "plugins"))
    cfg.quarantine_dir = str(source.get("quarantine_dir") or os.path.join(data_dir, "quarantine"))

    gateway = source.get("gateway") or {}
    cfg.gateway.device_key_file = str(gateway.get("device_key_file") or os.path.join(data_dir, "device.key"))
    claw = source.get("claw") or {}
    if claw.get("config_file"):
        cfg.claw.config_file = str(claw["config_file"])
    if claw.get("home_dir"):
        cfg.claw.home_dir = str(claw["home_dir"])
    return cfg


# ---------------------------------------------------------------------------
# Internals
# ---------------------------------------------------------------------------


def _config_to_masked_dict(cfg) -> dict:
    """Convert a Config dataclass tree into a dict with secrets masked."""
    def _convert(value):
        if is_dataclass(value):
            return {f.name: _convert(getattr(value, f.name)) for f in fields(value) if not f.name.startswith("_")}
        if isinstance(value, dict):
            return {k: _convert(v) for k, v in value.items()}
        if isinstance(value, list):
            return [_convert(v) for v in value]
        return value

    raw = _convert(cfg)
    if getattr(cfg, "_source_config_version", 0) != config_module.FIRST_CURRENT_CONFIG_VERSION:
        # virustotal_api_key is the literal v8 key a Secure Client config keeps; v9 has none.
        raw.get("scanners", {}).get("skill_scanner", {}).pop("virustotal_api_key", None)

    def _walk(node, key_hint: str = "") -> None:
        if isinstance(node, dict):
            # Header maps (canonical OTLP/HTTP destination headers, …)
            # carry bearer/API tokens under non-secret-looking keys such
            # as ``Authorization`` and ``x-honeycomb-team``; redact every
            # header value so none slips through (F-0221).
            in_headers = key_hint.lower() == "headers"
            # Webhook entries store the bearer secret inside ``url``.
            in_webhook = key_hint.lower() == "webhooks"
            for k, v in list(node.items()):
                if _is_secret_field(k) and isinstance(v, str) and v:
                    node[k] = "***"
                elif in_headers and isinstance(v, str) and v:
                    node[k] = "***"
                elif in_webhook and k.lower() == "url" and isinstance(v, str) and v:
                    node[k] = redact_webhook_url(v)
                else:
                    _walk(v, k)
        elif isinstance(node, list):
            for item in node:
                _walk(item, key_hint)

    _walk(raw)
    return raw


def _is_secret_field(key: str) -> bool:
    lowered = key.lower()
    # Env-var *name* fields (e.g. ``api_key_env``, ``hec_token_env``)
    # are not secrets — they're identifiers pointing to a secret stored
    # elsewhere. Never redact them.
    if lowered.endswith("_env"):
        return False
    for name in _SECRET_FIELDS:
        if lowered == name or lowered.endswith("_" + name):
            return True
    return False
