# Copyright 2026 Cisco Systems, Inc. and its affiliates
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# SPDX-License-Identifier: Apache-2.0

"""``defenseclaw registry`` — manage external skill / MCP catalog sources.

The group has two layers:

* **Non-interactive primitives** (the bulk of this file): every
  subcommand accepts the full operator-facing flag surface, validates
  inputs strictly when ``--non-interactive`` is set, and emits
  stable JSON with ``--json``. These are what the TUI and CI/CD
  pipelines call.
* **Interactive prompts** layered on top of the same callbacks via
  :func:`click.prompt` / :func:`click.confirm` (mirrors
  ``cmd_setup_webhook.py``). When stdin is a TTY and the operator
  hasn't passed ``--non-interactive``, missing required inputs are
  filled in via prompt; otherwise the command fails with exit code
  2 and ``error: --foo is required``.

The :command:`wizard` shortcut at the bottom of this module bundles the
add+sync flow with prompts so first-run discoverability is a single
command.
"""

from __future__ import annotations

import contextlib
import json as _json
import os
import re
import shutil
import sys
from typing import Any

import click

from defenseclaw import ux
from defenseclaw.config import (
    REGISTRY_CONTENT_TYPES,
    REGISTRY_KINDS,
    Config,
    RegistrySource,
)
from defenseclaw.context import AppContext, pass_ctx
from defenseclaw.registries import (
    EntryVerdict,
    SourceIndex,
    SyncReport,
    load_index,
    sync_all,
    sync_source,
)
from defenseclaw.registries import (
    remove_source as remove_source_cache,
)
from defenseclaw.registries.adapters import IngestError, fetch_manifest
from defenseclaw.registries.manifest import ManifestEntry, ManifestError
from defenseclaw.registries.sync import (
    ScanCallback,
    manual_set_verdict,
    promote_from_cache,
)
from defenseclaw.registry_policy import (
    RegistryRequiredResult,
    RegistryRequiredUpdateError,
    set_registry_required,
)

# ---------------------------------------------------------------------------
# Validation helpers
# ---------------------------------------------------------------------------

# Conservative kebab-case identifier — keeps source ids safe to use as
# a directory name under ~/.defenseclaw/registries/<id> and as part of
# the AssetPolicyRule.Reason field "registry:<id>".
_SOURCE_ID_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{1,63}$")
_ENV_NAME_RE = re.compile(r"^[A-Z][A-Z0-9_]{0,127}$")


def _require(value: Any, flag: str, *, non_interactive: bool) -> Any:
    """Either return *value* unchanged or raise SystemExit(2).

    When ``non_interactive`` is True we treat a missing value as a
    hard error (matches the rule "exits non-zero on missing required
    input when --non-interactive is set"). Interactive callers fill
    the value with :func:`click.prompt` *before* calling this.
    """
    if value is None or value == "":
        if non_interactive:
            click.echo(f"error: {flag} is required", err=True)
            raise SystemExit(2)
        click.echo(f"error: {flag} is required", err=True)
        raise SystemExit(2)
    return value


def _validate_source_id(sid: str) -> str:
    sid = sid.strip().lower()
    if not _SOURCE_ID_RE.match(sid):
        raise click.BadParameter(
            f"id {sid!r} must match {_SOURCE_ID_RE.pattern!r} "
            "(lowercase letters, digits, dot, dash, underscore; 2-64 chars)"
        )
    return sid


def _validate_kind(kind: str) -> str:
    kind = kind.strip().lower()
    if kind not in REGISTRY_KINDS:
        raise click.BadParameter(
            f"kind must be one of {', '.join(REGISTRY_KINDS)} (got {kind!r})"
        )
    return kind


def _validate_content(content: str) -> str:
    c = content.strip().lower()
    if c not in REGISTRY_CONTENT_TYPES:
        raise click.BadParameter(
            f"content must be one of {', '.join(REGISTRY_CONTENT_TYPES)} (got {content!r})"
        )
    return c


def _validate_auth_env(env: str) -> str:
    env = env.strip()
    if not env:
        return ""
    if not _ENV_NAME_RE.match(env):
        raise click.BadParameter(
            f"auth-env must be an env var NAME, not a value (got {env!r}). "
            "Set the actual token via: export DEFENSECLAW_REGISTRY_TOKEN=...",
        )
    return env


def _validate_file_url(kind: str, url: str) -> None:
    """For ``kind=file``, fail fast at add/edit time if the path isn't
    absolute.

    The file adapter rejects relative paths at sync time (because
    ``~/.defenseclaw`` and the operator's CWD aren't guaranteed to
    line up at admission), but discovering that ten minutes later
    when the cron job fires is poor UX. Catch the same condition at
    config-write time so the operator gets the error before they
    walk away.
    """
    if kind != "file":
        return
    val = (url or "").strip()
    # Tolerate a leading file:// scheme — the adapter strips it
    # before checking, so we should accept the same form here.
    bare = val[len("file://"):] if val.lower().startswith("file://") else val
    if not bare:
        # The caller (add/edit) already enforces a non-empty URL for
        # kind=file via _require / the per-kind url-required block.
        return
    expanded = os.path.expanduser(bare)
    if not os.path.isabs(expanded):
        raise click.BadParameter(
            f"--url for kind=file must be an absolute path (got {url!r}). "
            "Use $PWD/manifest.yaml or a fully-qualified path.",
        )


def _missing_file_warning(kind: str, url: str) -> str | None:
    """Warn when a kind=file manifest path does not exist yet (GAP-2282).

    The source is still registered (the file may be written later),
    but the operator learns now instead of at the first sync.
    """
    if kind != "file":
        return None
    val = (url or "").strip()
    bare = val[len("file://"):] if val.lower().startswith("file://") else val
    path = os.path.expanduser(bare)
    if not bare or os.path.isfile(path):
        return None
    # GAP-2306: an existing directory (or other non-file) is not "missing";
    # say what sync will say instead.
    if os.path.isdir(path):
        return f"{path} is a directory, not a manifest file; sync will fail until --url points at a file."
    if os.path.exists(path):
        return f"{path} is not a regular file; sync will fail until it is."
    return f"{path} does not exist yet; sync will fail until it does."


def _find_source(cfg: Config, sid: str) -> RegistrySource:
    sid = sid.strip().lower()
    for s in cfg.registries.sources:
        if s.id == sid:
            return s
    # GAP-1928: the shared not-found shape, with the valid ids, and exit 1
    # (exit 2 stays for usage errors).
    message = ux.not_found_message(
        "registry source",
        sid,
        (s.id for s in cfg.registries.sources),
        "defenseclaw registry list",
        empty_hint="Add one with: defenseclaw registry add <id> ... (or defenseclaw registry wizard).",
    )
    click.echo(f"Error: {message}", err=True)
    raise SystemExit(1)


def _require_writable_cfg(app: AppContext, command: str) -> Config:
    """``_require_cfg`` for a command that changes config.yaml: a managed device
    refuses it first, with exit 3 (GAP-0052)."""
    from defenseclaw.enforce.asset_lists import refuse_config_writer_on_managed_device

    cfg = _require_cfg(app)
    refuse_config_writer_on_managed_device(cfg, f"registry {command}", "registry")
    return cfg


def _require_cfg(app: AppContext) -> Config:
    """Return ``app.cfg`` after asserting it is loaded.

    AppContext.cfg is typed as ``Optional[Config]`` because the
    bootstrapper instantiates the context before parsing config. By the
    time any registry subcommand runs, ``main.py`` has already filled
    ``cfg`` in (or aborted with an error), so the None case here is
    impossible in practice. We still guard explicitly so that:

      * mypy can narrow the type for every downstream attribute access
        without a per-callsite ``assert``;
      * if a future refactor accidentally invokes a registry command on
        an unbootstrapped context, the failure is loud rather than a
        confusing AttributeError on ``.registries`` half a stack down.
    """
    cfg = app.cfg
    if cfg is None:
        # Should not happen in normal CLI flow — main() always loads cfg
        # before dispatching. Keep the message terse and operator-facing.
        raise click.ClickException(
            "internal: configuration is not loaded; run `defenseclaw setup` first"
        )
    return cfg


def _emit_json(payload: Any) -> None:
    ctx = click.get_current_context(silent=True)
    if ctx is not None:
        ctx.meta[_JSON_OUTPUT_KEY] = True
    click.echo(_json.dumps(payload, indent=2, sort_keys=True))


# The gateway reloads asset_policy hot from the new configuration generation
# (spec 2.4), so a registry change reaches agent hooks without a restart
# (GAP-0056). A Secure Client gateway keeps the start-time asset policy of
# main (issue #1092), so there a registry command that changed asset_policy
# still restarts a running gateway on its way out (GAP-2422).
_JSON_OUTPUT_KEY = "defenseclaw.registry.json_output"


def _asset_policy_fingerprint(cfg: Any) -> str | None:
    policy = getattr(cfg, "asset_policy", None)
    return None if policy is None else repr(policy)


def _apply_asset_policy_to_gateway(ctx: click.Context, app: AppContext, before: str) -> None:
    if _asset_policy_fingerprint(app.cfg) == before:
        return
    from defenseclaw.commands import cmd_policy, cmd_setup
    from defenseclaw.enforce import asset_lists

    if not cmd_policy._gateway_pid_alive(app):
        return  # a stopped gateway loads the saved policy when it starts
    quiet = bool(ctx.meta.get(_JSON_OUTPUT_KEY))
    if not asset_lists.is_secure_client(app.cfg):
        if not quiet:
            ux.ok("The running gateway applies the new asset policy now, without a restart.")
        return
    # --json keeps stdout a single JSON document; the restart progress goes to stderr.
    with contextlib.redirect_stdout(sys.stderr) if quiet else contextlib.nullcontext():
        restarted = cmd_setup._restart_defense_gateway(app.cfg.data_dir, start_if_stopped=False)
    if restarted:
        if not quiet:
            ux.ok("Restarted the gateway; agent hooks use the new asset policy now.")
        return
    ux.echo(
        "  \u26a0 The change is saved, but the gateway restart failed, so agent hooks "
        "still use the old asset policy. Run: defenseclaw-gateway restart",
        err=True,
    )


def _source_to_dict(source: RegistrySource) -> dict[str, Any]:
    return {
        "id": source.id,
        "kind": source.kind,
        "url": source.url,
        "content": source.content,
        "auth_env": source.auth_env,
        "enabled": source.enabled,
        "last_sync": source.last_sync,
        "last_status": source.last_status,
    }


# ---------------------------------------------------------------------------
# Group + add / edit
# ---------------------------------------------------------------------------

@click.group("registry")
@click.pass_context
def registry(ctx: click.Context) -> None:
    """Manage external skill / MCP catalog sources.

    A registry source is a fetchable manifest (corporate HTTPS YAML,
    smithery.ai, a git repo containing defenseclaw-registry.yaml, and
    others) that DefenseClaw ingests on demand. Synced entries are
    scanned with the skill / MCP scanners, and clean ones are promoted
    into asset_policy.skill.registry or asset_policy.mcp.registry, so
    admission decisions can name the source of each rule.

    Start with 'defenseclaw registry wizard', or 'registry add' then
    'registry sync'.
    """
    app = ctx.find_object(AppContext)
    before = _asset_policy_fingerprint(getattr(app, "cfg", None))
    if app is not None and before is not None:
        ctx.call_on_close(lambda: _apply_asset_policy_to_gateway(ctx, app, before))


@registry.command("add")
@click.argument("source_id", required=False)
@click.option("--kind", type=click.Choice(REGISTRY_KINDS, case_sensitive=False),
              default=None, help="Source kind (clawhub / smithery / http_yaml / ...)")
@click.option("--url", default=None, help="Manifest URL or git repo URL")
@click.option("--content", type=click.Choice(REGISTRY_CONTENT_TYPES, case_sensitive=False),
              default=None, help="Declared content type (skill / mcp / both)")
@click.option("--auth-env", default=None,
              help="ENV VAR NAME holding a bearer token (never the literal token)")
@click.option("--enabled/--disabled", default=True, help="Mark source enabled or disabled")
@click.option("--non-interactive", is_flag=True,
              help="Skip prompts; required flags must be present")
@click.option("--json", "emit_json", is_flag=True, help="Emit JSON")
@pass_ctx
def add_cmd(  # noqa: PLR0913 - mirrors the prompt surface
    app: AppContext,
    source_id: str | None,
    kind: str | None,
    url: str | None,
    content: str | None,
    auth_env: str | None,
    enabled: bool,
    non_interactive: bool,
    emit_json: bool,
) -> None:
    """Register a new registry source.

    Interactive (default): prompts for any missing required field.

    Non-interactive: ``--non-interactive`` plus all required flags.

    Examples:

    \b
      defenseclaw registry add corp-skills \\
          --kind http_yaml \\
          --url https://catalog.example.com/skills.yaml \\
          --content skill \\
          --non-interactive

    \b
      defenseclaw registry add smithery-public \\
          --kind smithery --content mcp --non-interactive

    \b
      defenseclaw registry add clawhub --kind clawhub --content skill --non-interactive
    """
    cfg = _require_writable_cfg(app, "add")

    if not non_interactive:
        if not source_id:
            source_id = click.prompt("Source id (kebab-case)", default="corp-skills")
        if not kind:
            kind = click.prompt(
                f"Kind ({'/'.join(REGISTRY_KINDS)})",
                default="http_yaml",
            )
        if not content:
            content = click.prompt(
                f"Content ({'/'.join(REGISTRY_CONTENT_TYPES)})",
                default="skill",
            )
        # URL is optional for clawhub (defaults to npmjs) and for
        # skills_sh (defaults to https://skills.sh curated view). The
        # adapter parses the URL field permissively — empty string,
        # a bare view keyword (curated/all-time/trending/hot), or a
        # full https URL with query params are all accepted.
        if kind not in ("clawhub", "skills_sh") and not url:
            url = click.prompt(
                "Manifest path (absolute)" if kind == "file" else "Manifest URL",
                default="",
            )
        # A file source is read from disk, so no token is ever sent (GAP-2123).
        if not auth_env and kind.strip().lower() != "file" and click.confirm(
            "Use an auth token (read from an env var)?", default=False,
        ):
            auth_env = click.prompt("Env var name", default="DEFENSECLAW_REGISTRY_TOKEN")

    source_id = _require(source_id, "--id", non_interactive=non_interactive)
    kind = _require(kind, "--kind", non_interactive=non_interactive)
    content = _require(content, "--content", non_interactive=non_interactive)

    sid = _validate_source_id(source_id)
    kind = _validate_kind(kind)
    content = _validate_content(content)
    auth_env = _validate_auth_env(auth_env or "")
    url = (url or "").strip()
    if kind in ("http_yaml", "http_json", "git", "file") and not url:
        click.echo(
            f"error: --url is required for kind={kind}",
            err=True,
        )
        raise SystemExit(2)
    _validate_file_url(kind, url)

    if any(s.id == sid for s in cfg.registries.sources):
        click.echo(f"error: source {sid!r} already exists; use 'registry edit'", err=True)
        raise SystemExit(2)

    new_source = RegistrySource(
        id=sid,
        kind=kind,
        url=url,
        content=content,
        auth_env=auth_env,
        enabled=enabled,
    )
    cfg.registries.sources.append(new_source)
    cfg.save()
    missing_file = _missing_file_warning(kind, url)

    add_details = f"id={sid} kind={kind} content={content} url={url}"
    if emit_json:
        _log_registry_action(app, "registry-add", sid, add_details)
        payload: dict[str, Any] = {"action": "add", "source": _source_to_dict(new_source)}
        if missing_file:
            payload["warning"] = missing_file
        _emit_json(payload)
        return
    ux.ok(f"Registered registry source {sid!r}.")
    if missing_file:
        ux.warn(missing_file)
    # The success line first, then any stopped-gateway note (GAP-1718).
    _log_registry_action(app, "registry-add", sid, add_details)
    # The wizard offers the sync itself and prints this only on "n" (GAP-2075).
    if not click.get_current_context().meta.get(_WIZARD_SYNC_PROMPT_KEY):
        _print_sync_hint(sid)


_WIZARD_SYNC_PROMPT_KEY = "defenseclaw.registry.wizard_offers_sync"


def _print_sync_hint(sid: str) -> None:
    ux.subhead(
        f"Run `defenseclaw registry sync {sid}` to fetch + scan + promote entries."
    )


@registry.command("edit")
@click.argument("source_id")
@click.option("--kind", type=click.Choice(REGISTRY_KINDS, case_sensitive=False),
              default=None, help="Source kind (clawhub / smithery / http_yaml / ...)")
@click.option("--url", default=None, help="Manifest URL or git repo URL")
@click.option("--content", type=click.Choice(REGISTRY_CONTENT_TYPES, case_sensitive=False),
              default=None, help="What the source lists (skills, MCP servers, or both)")
@click.option("--auth-env", default=None,
              help="Env var NAME (use --clear-auth-env to remove)")
@click.option("--clear-auth-env", is_flag=True, help="Drop auth_env back to empty")
@click.option("--enabled/--disabled", default=None,
              help="Toggle the enabled flag")
@click.option("--non-interactive", is_flag=True, help="Never prompt; fail if a required value is missing.")
@click.option("--json", "emit_json", is_flag=True, help="Print the result as JSON.")
@pass_ctx
def edit_cmd(  # noqa: PLR0913
    app: AppContext,
    source_id: str,
    kind: str | None,
    url: str | None,
    content: str | None,
    auth_env: str | None,
    clear_auth_env: bool,
    enabled: bool | None,
    non_interactive: bool,
    emit_json: bool,
) -> None:
    """Update an existing source. Only the flags you pass are changed.

    With no mutating flags, the command falls into an interactive
    prompt that walks every editable field with the current value as
    the default. As soon as **any** mutating flag is passed
    (``--kind`` / ``--url`` / ``--content`` / ``--auth-env`` /
    ``--clear-auth-env`` / ``--enabled`` / ``--disabled`` /
    ``--non-interactive``), prompts are suppressed entirely so the
    docstring promise — "only the flags you pass are changed" —
    holds. Use the bare form (no flags) when you want to re-confirm
    every field.
    """
    cfg = _require_writable_cfg(app, "edit")
    source = _find_source(cfg, source_id)
    before = {field: getattr(source, field) for field in _EDIT_AUDIT_FIELDS}

    any_mutating = any(v is not None for v in (
        kind, content, url, auth_env, enabled,
    )) or clear_auth_env

    if not non_interactive and not any_mutating:
        if kind is None:
            new = click.prompt("Kind", default=source.kind)
            kind = new if new != source.kind else None
        if content is None:
            new = click.prompt("Content", default=source.content)
            content = new if new != source.content else None
        if url is None:
            new = click.prompt("URL", default=source.url or "")
            url = new if new != source.url else None
        if auth_env is None and not clear_auth_env:
            cur = source.auth_env or "(none)"
            new = click.prompt(
                "Auth env (or 'none' to clear)", default=cur,
            )
            if new == "none" or new == "":
                clear_auth_env = True
            elif new != cur:
                auth_env = new

    if kind is not None:
        source.kind = _validate_kind(kind)
    if content is not None:
        source.content = _validate_content(content)
    if url is not None:
        source.url = (url or "").strip()
    if clear_auth_env:
        source.auth_env = ""
    elif auth_env is not None:
        source.auth_env = _validate_auth_env(auth_env)
    if enabled is not None:
        source.enabled = enabled

    # Validate the post-edit (kind, url) pair so flipping an
    # ``http_yaml`` source to ``kind=file`` without re-supplying the
    # ``--url`` (or vice versa) fails before the next sync.
    _validate_file_url(source.kind, source.url)

    # A no-op edit says so instead of "Updated" (GAP-2339); the audit row
    # still records it as "unchanged".
    changed = any(before[field] != getattr(source, field) for field in _EDIT_AUDIT_FIELDS)
    if changed:
        cfg.save()
    missing_file = _missing_file_warning(source.kind, source.url)
    edit_details = _registry_edit_details(source, before)
    if emit_json:
        _log_registry_action(app, "registry-edit", source.id, edit_details)
        edit_payload: dict[str, Any] = {
            "action": "edit", "changed": changed, "source": _source_to_dict(source),
        }
        if missing_file:
            edit_payload["warning"] = missing_file
        _emit_json(edit_payload)
        return
    if changed:
        ux.ok(f"Updated registry source {source.id!r}.")
    else:
        ux.ok(f"No changes: registry source {source.id!r} already has these settings.")
    if missing_file:
        ux.warn(missing_file)
    _log_registry_action(app, "registry-edit", source.id, edit_details)


# The fields `registry edit` can change, in the order its audit row names them.
_EDIT_AUDIT_FIELDS = ("kind", "content", "url", "auth_env", "enabled")


def _registry_edit_details(source: RegistrySource, before: dict[str, Any]) -> str:
    """Audit details of an edit: the id and each changed field as old->new.

    Every edit row said only ``id=<source>``, so a disable could not be told
    apart from any other edit (GAP-2211). auth_env is an env var name, not
    its value.
    """

    def _fmt(value: Any) -> str:
        if isinstance(value, bool):
            return "true" if value else "false"
        return str(value) if value not in (None, "") else '""'

    changes = [
        f"{field}={_fmt(before[field])}->{_fmt(getattr(source, field))}"
        for field in _EDIT_AUDIT_FIELDS
        if before[field] != getattr(source, field)
    ]
    return " ".join([f"id={source.id}", *(changes or ["unchanged"])])


# ---------------------------------------------------------------------------
# list / show / remove
# ---------------------------------------------------------------------------

@registry.command("list")
@click.option("--json", "emit_json", is_flag=True, help="Print the result as JSON.")
@pass_ctx
def list_cmd(app: AppContext, emit_json: bool) -> None:
    """List configured registry sources.

    The ``ENTRIES`` column reports cached counts as
    ``total (clean/warning/blocked/error/rejected)`` from the on-disk index — a
    dash means the source has never been synced. A source whose last
    sync failed is named below the table. Counts are
    deliberately read fresh from ``index.json`` rather than the
    config file so manual ``approve`` / ``reject`` calls (which
    rewrite the index) are reflected without forcing an additional
    config write.
    """
    cfg = _require_cfg(app)
    sources = list(cfg.registries.sources)
    indices: dict[str, SourceIndex] = {
        s.id: load_index(cfg.data_dir, s.id) for s in sources
    }
    if emit_json:
        out: list[dict[str, Any]] = []
        for s in sources:
            d = _source_to_dict(s)
            idx = indices.get(s.id)
            if idx is not None:
                d["entries"] = {
                    "total": idx.entry_count,
                    "clean": idx.clean_count,
                    "warning": idx.warning_count,
                    "blocked": idx.blocked_count,
                    "error": idx.error_count,
                    "rejected": idx.rejected_count,
                }
            out.append(d)
        _emit_json(out)
        return
    if not sources:
        ux.subhead("No registry sources configured.")
        ux.subhead("Add one with: defenseclaw registry add <id> ...")
        return
    click.echo()
    ux.section("Registry sources")
    # Size the ID column to the longest ID and give the URL the rest of the
    # terminal, so a long ID never shifts the row (GAP-2405).
    id_w = max([24] + [len(s.id) for s in sources])
    fixed_w = 2 + id_w + 1 + 13 + 9 + 4 + 19 + 23
    url_w = max(32, shutil.get_terminal_size((120, 24)).columns - fixed_w - 1)
    longest_url = max([3] + [len(s.url or "") for s in sources])
    click.echo(
        f"  {'ID':<{id_w}} {'KIND':<12} {'CONTENT':<8} {'ON':<3} "
        f"{'ENTRIES':<18} {'LAST SYNC':<22} URL"
    )
    click.echo(
        f"  {'-' * id_w} {'-' * 12} {'-' * 8} {'-' * 3} "
        f"{'-' * 18} {'-' * 22} {'-' * min(url_w, longest_url)}"
    )
    for s in sources:
        on = "yes" if s.enabled else "no"
        last = s.last_sync or "-"
        url = s.url or ""
        if len(url) > url_w:
            url = url[: url_w - 3] + "..."
        idx = indices.get(s.id)
        if idx is None or idx.entry_count == 0 and not s.last_sync:
            entries = "-"
        else:
            entries = (
                f"{idx.entry_count} "
                f"({idx.clean_count}/{idx.warning_count}/{idx.blocked_count}/{idx.error_count}"
                f"/{idx.rejected_count})"
            )
        click.echo(
            f"  {s.id:<{id_w}} {s.kind:<12} {s.content:<8} {on:<3} "
            f"{entries:<18} {last:<22} {url}"
        )
    click.echo()
    # GAP-2371: a reject only stops promotion, so it is not counted as blocked.
    ux.subhead("ENTRIES column: total (clean/warning/blocked/error/rejected)")
    # A failed last sync must not look like a healthy one (GAP-2210).
    for s in sources:
        if (s.last_status or "").startswith("error"):
            ux.warn(
                f"The last sync of {s.id} failed. "
                f"Run 'defenseclaw registry show {s.id}' for the error."
            )


def _safe_error_detail(raw: str | None) -> str:
    """Collapse whitespace and escape terminal control characters for display."""
    collapsed = " ".join((raw or "").split())
    if not collapsed:
        return ""
    return "".join(
        f"\\x{ord(ch):02x}" if (ord(ch) < 0x20 or 0x7F <= ord(ch) <= 0x9F) else ch
        for ch in collapsed
    )


@registry.command("show")
@click.argument("source_id")
@click.option("--json", "emit_json", is_flag=True, help="Print the result as JSON.")
@pass_ctx
def show_cmd(app: AppContext, source_id: str, emit_json: bool) -> None:
    """Pretty-print a single source plus a quick verdict summary."""
    cfg = _require_cfg(app)
    source = _find_source(cfg, source_id)
    idx = load_index(cfg.data_dir, source.id)
    if emit_json:
        _emit_json({
            "source": _source_to_dict(source),
            "index": idx.to_dict(),
        })
        return
    click.echo()
    state = ux._style("enabled", fg="green") if source.enabled else ux.dim("disabled")
    click.echo(f"  {ux.bold(source.id)} [{source.kind}/{source.content}] {state}")
    click.echo(f"    {ux.dim('URL:')}            {source.url or '(none)'}")
    if source.auth_env:
        click.echo(f"    {ux.dim('Auth env:')}       {source.auth_env} (value not shown)")
    click.echo(f"    {ux.dim('Last sync:')}      {source.last_sync or '(never)'}")
    click.echo(f"    {ux.dim('Last status:')}    {source.last_status or '-'}")
    click.echo(f"    {ux.dim('Entries:')}        {idx.entry_count}")
    click.echo(
        f"    {ux.dim('Verdicts:')}       "
        f"{idx.clean_count} clean, {idx.warning_count} warning, "
        f"{idx.blocked_count} blocked, {idx.error_count} error, {idx.rejected_count} rejected",
    )
    errors = [v for v in idx.verdicts if v.status == "error"]
    if errors:
        # Show the stored scan failure causes so `registry show` names why
        # entries errored instead of only printing an error count (GAP-2369).
        click.echo(f"    {ux.dim('Errors:')}")
        for entry in errors[:5]:
            detail = _safe_error_detail(entry.error) or "no error detail recorded"
            click.echo(f"      - {entry.name} ({entry.type}): {detail}")
        if len(errors) > 5:
            click.echo(
                f"      ... and {len(errors) - 5} more "
                f"(run 'defenseclaw registry entries {source.id} --status error --json')"
            )
    click.echo()


def _log_registry_action(app: AppContext, action: str, target: str, details: str) -> None:
    """Record a saved registry change; a stopped gateway only skips the audit event.

    The config is already saved, so a stopped gateway prints one warning on
    stderr instead of a traceback and rc=1 (like policy and setup webhook).
    The target is the source id, entry or policy scope the change is about,
    so audit filters find it without parsing details (GAP-2280).
    """
    if not app.logger:
        return
    from defenseclaw.logger import CanonicalObservabilityUnavailableError

    try:
        app.logger.log_action(action, target or "config", details)
    except CanonicalObservabilityUnavailableError:
        from defenseclaw.commands._audit_notice import NOT_RECORDED_WARNING

        ux.echo(NOT_RECORDED_WARNING, err=True)


@registry.command("remove")
@click.argument("source_id")
@click.option("--keep-cache", is_flag=True,
              help="Keep ~/.defenseclaw/registries/<id> on disk")
@click.option("--non-interactive", "--yes", "-y", "non_interactive", is_flag=True,
              help="Remove without the confirmation prompt (--yes and --non-interactive are the same).")
@click.option("--json", "emit_json", is_flag=True, help="Print the result as JSON.")
@pass_ctx
def remove_cmd(
    app: AppContext,
    source_id: str,
    keep_cache: bool,
    non_interactive: bool,
    emit_json: bool,
) -> None:
    """Delete a source and (by default) drop its on-disk cache.

    Promoted ``asset_policy`` rules whose ``Reason="registry:<id>"``
    are removed from config too — the registry source is the source
    of truth for those entries.
    """
    cfg = _require_writable_cfg(app, "remove")
    source = _find_source(cfg, source_id)
    sid = source.id

    if not non_interactive and not click.confirm(
        f"Remove registry source {sid!r}?", default=False,
    ):
        ux.subhead("Aborted.")
        return

    cfg.registries.sources = [s for s in cfg.registries.sources if s.id != sid]
    reason = f"registry:{sid}"
    cfg.asset_policy.skill.registry = [
        r for r in cfg.asset_policy.skill.registry if r.reason != reason
    ]
    cfg.asset_policy.mcp.registry = [
        r for r in cfg.asset_policy.mcp.registry if r.reason != reason
    ]
    cfg.save()

    if not keep_cache:
        remove_source_cache(cfg.data_dir, sid)

    if emit_json:
        _log_registry_action(app, "registry-remove", sid, f"id={sid}")
        _emit_json({"action": "remove", "source_id": sid})
        return
    ux.ok(f"Removed registry source {sid!r}.")
    _log_registry_action(app, "registry-remove", sid, f"id={sid}")


# ---------------------------------------------------------------------------
# test — dry-run fetch + parse, no cache / no asset_policy mutation
# ---------------------------------------------------------------------------

@registry.command("test")
@click.argument("source_id")
@click.option("--allow-private", is_flag=True,
              help="Permit RFC1918 / ULA destinations (off by default)")
@click.option("--show-entries", "-e", is_flag=True,
              help="Print every entry name + type instead of just summary")
@click.option("--limit", type=int, default=20,
              help="With --show-entries, cap the row count (default 20)")
@click.option("--json", "emit_json", is_flag=True, help="Print the result as JSON.")
@pass_ctx
def test_cmd(
    app: AppContext,
    source_id: str,
    allow_private: bool,
    show_entries: bool,
    limit: int,
    emit_json: bool,
) -> None:
    """Dry-run a source: fetch + parse the manifest, no cache writes.

    Useful before ``registry sync`` to confirm credentials and
    the manifest's shape without touching ``index.json``,
    ``manifest.yaml``, or ``asset_policy``. The SSRF guard, size
    cap, redirect policy, and content-type filter all apply
    exactly as they do in the real sync path so a successful
    ``registry test`` is a strong signal that the next sync will
    behave the same way.
    """
    cfg = _require_cfg(app)
    source = _find_source(cfg, source_id)

    try:
        manifest, raw = fetch_manifest(source, allow_private=allow_private)
    except (IngestError, ManifestError) as exc:
        # Mirror the wording of sync_source's report.errors so log
        # consumers don't have to special-case test-vs-sync.
        msg = str(exc) if isinstance(exc, ManifestError) else f"fetch failed: {exc}"
        if emit_json:
            _emit_json({
                "ok": False,
                "source_id": source.id,
                "error": str(exc),
            })
        else:
            click.echo(f"error: {msg}", err=True)
        raise SystemExit(2) from exc

    # Apply the same content filter sync_source does so the dry-run
    # exactly matches what would land in the cache.
    filtered = manifest.filter_by_content(source.content)

    skill_count = sum(1 for e in filtered if e.is_skill())
    mcp_count = sum(1 for e in filtered if e.is_mcp())

    skip_notes = list(getattr(manifest, "notes", []) or []) if not filtered else []
    payload: dict[str, Any] = {
        "ok": not skip_notes,
        "source_id": source.id,
        "publisher": manifest.publisher,
        "schema_version": manifest.schema_version,
        "generated_at": manifest.generated_at,
        "fetched_bytes": len(raw),
        "entries": {
            "total": len(filtered),
            "skills": skill_count,
            "mcps": mcp_count,
        },
    }

    if show_entries:
        rows = []
        for entry in filtered[: max(0, int(limit))]:
            rows.append({
                "name": entry.name,
                "type": entry.type,
                "version": entry.version,
                "publisher": entry.publisher or manifest.publisher,
            })
        payload["entries"]["rows"] = rows
        payload["entries"]["truncated"] = len(filtered) > len(rows)

    if skip_notes:
        payload["skip_reasons"] = skip_notes

    if emit_json:
        _emit_json(payload)
        return

    click.echo()
    ux.section(f"Dry-run: {source.id}")
    click.echo(f"  {ux.dim('Publisher:')}      {manifest.publisher or '(none)'}")
    click.echo(f"  {ux.dim('Schema:')}         v{manifest.schema_version}")
    if manifest.generated_at:
        click.echo(f"  {ux.dim('Generated at:')}   {manifest.generated_at}")
    click.echo(f"  {ux.dim('Bytes fetched:')}  {len(raw):,}")
    click.echo(
        f"  {ux.dim('Entries:')}        {len(filtered)} "
        f"({skill_count} {'skill' if skill_count == 1 else 'skills'}, "
        f"{mcp_count} {'MCP server' if mcp_count == 1 else 'MCP servers'})"
    )
    if show_entries and filtered:
        click.echo()
        ux.subhead(f"First {min(limit, len(filtered))} entries:")
        for entry in filtered[: max(0, int(limit))]:
            ver = f" v{entry.version}" if entry.version else ""
            click.echo(f"    [{entry.type}] {entry.name}{ver}")
        if len(filtered) > limit:
            ux.subhead(f"  … {len(filtered) - limit} more (raise --limit to see)")
    click.echo()
    if skip_notes:
        # GAP-1640: zero entries is not a successful fetch; say why.
        ux.warn("Dry-run found no usable entries: " + "; ".join(skip_notes))
        return
    ux.ok(
        f"Dry-run successful — run `defenseclaw registry sync {source.id}` "
        "to persist + scan + promote.",
    )


# ---------------------------------------------------------------------------
# sync
# ---------------------------------------------------------------------------

@registry.command("sync")
@click.argument("source_ids", nargs=-1)
@click.option("--all", "sync_all_flag", is_flag=True, help="Sync every enabled source")
@click.option("--include-disabled", is_flag=True,
              help="With --all, also sync disabled sources")
@click.option("--scan/--no-scan", default=True,
              help="Run skill/MCP scanners on each entry (default: yes)")
@click.option("--scan-stdio", is_flag=True,
              help="Also scan stdio MCP entries, which SPAWNS the "
                   "publisher-controlled package (off by default)")
@click.option("--allow-private", is_flag=True,
              help="Permit RFC1918 / ULA destinations (off by default)")
@click.option("--no-promote", is_flag=True,
              help="Don't append promoted rules to asset_policy")
@click.option("--json", "emit_json", is_flag=True, help="Print the result as JSON.")
@pass_ctx
def sync_cmd(  # noqa: PLR0913
    app: AppContext,
    source_ids: tuple[str, ...],
    sync_all_flag: bool,
    include_disabled: bool,
    scan: bool,
    scan_stdio: bool,
    allow_private: bool,
    no_promote: bool,
    emit_json: bool,
) -> None:
    """Fetch, scan, and promote entries from one or more sources.

    Examples:

    \b
      defenseclaw registry sync corp-skills
      defenseclaw registry sync --all
      defenseclaw registry sync --all --no-scan       # metadata-only refresh
      defenseclaw registry sync corp-skills --no-promote   # preview
      defenseclaw registry sync corp-mcp --scan-stdio      # opt-in stdio scan

    \b
    Scanning a stdio MCP entry starts the publisher's package on this
    machine, so sync scans stdio entries only with --scan-stdio and
    prints a one-line notice for each entry it skipped.
    Remote (URL) MCP entries start no local process and are always scanned.
    """
    cfg = _require_writable_cfg(app, "sync")

    callback: ScanCallback | None = (
        _make_scan_callback(app, allow_private=allow_private, scan_stdio=scan_stdio)
        if scan else None
    )
    # GAP-2327: a fetch plus a remote MCP scan can take 10 s or more; say
    # what is running on an interactive stderr so the CLI does not look hung.
    progress = not emit_json and _stderr_is_tty()
    if progress and callback is not None:
        callback = _with_scan_progress(callback, scan_stdio=scan_stdio)

    if sync_all_flag:
        if source_ids:
            click.echo(
                "error: pass either --all or explicit source ids, not both",
                err=True,
            )
            raise SystemExit(2)
        if progress:
            click.echo("Syncing all enabled registry sources ...", err=True)
        reports = sync_all(
            cfg,
            cfg.data_dir,
            scan_callback=callback,
            allow_private=allow_private,
            auto_promote=not no_promote,
            include_disabled=include_disabled,
        )
    else:
        if not source_ids:
            click.echo(
                "error: pass at least one source id, or --all",
                err=True,
            )
            raise SystemExit(2)
        reports = []
        for sid in source_ids:
            source = _find_source(cfg, sid)
            if progress:
                click.echo(f"Fetching {source.id} ...", err=True)
            reports.append(sync_source(
                cfg,
                cfg.data_dir,
                source,
                scan_callback=callback,
                allow_private=allow_private,
                auto_promote=not no_promote,
                save=False,
            ))
        cfg.save()

    # A sync can promote entries into asset_policy.<type>.registry, which
    # admission reads: audit every run with what it changed (GAP-1518), as its
    # own registry-sync action on the source (GAP-2280). The config is already
    # saved, so a stopped gateway only skips the events, with one warning
    # (GAP-2236).
    if app.logger:
        from defenseclaw.commands._audit_notice import saved_change_audit

        audit = saved_change_audit(app.logger)
        for r in reports:
            audit.log_action(
                "registry-sync", r.source_id,
                f"sync id={r.source_id} fetched={r.fetched} scanned={r.scanned} skipped={r.skipped} "
                f"promoted_skills={r.promoted_skills} promoted_mcps={r.promoted_mcps} "
                f"blocked={r.blocked} errors={len(r.errors)} promote={'off' if no_promote else 'on'}",
            )

    if emit_json:
        _emit_json([r.to_dict() for r in reports])
    elif not reports:
        _print_nothing_to_sync(cfg)
    else:
        _print_sync_reports(reports)
    if any(not r.ok() for r in reports):
        # A failed fetch or entry scan is not a successful sync (GAP-1357).
        raise SystemExit(1)


def _stderr_is_tty() -> bool:
    try:
        return sys.stderr.isatty()
    except (AttributeError, ValueError):
        return False


def _with_scan_progress(callback: ScanCallback, *, scan_stdio: bool) -> ScanCallback:
    """Print one stderr line before each entry scan (GAP-2327)."""

    def _scan(source: RegistrySource, entry: ManifestEntry):  # type: ignore[no-untyped-def]
        note = ""
        if entry.is_mcp():
            if (entry.transport or "stdio") != "stdio":
                note = " (remote, can take up to a minute)"
            elif not scan_stdio:
                # The callback prints its own "skipping stdio MCP scan" notice.
                return callback(source, entry)
        click.echo(f"  scanning {entry.type}:{entry.name}{note} ...", err=True)
        return callback(source, entry)

    return _scan


def _promoted_label(skills: int, mcps: int) -> str:
    """Spell out promoted counts: ``0``, ``1 MCP``, ``2 skills, 1 MCP``."""
    parts = []
    if skills:
        parts.append(f"{skills} skill" + ("" if skills == 1 else "s"))
    if mcps:
        parts.append(f"{mcps} MCP" + ("" if mcps == 1 else "s"))
    return ", ".join(parts) or "0"


def _print_nothing_to_sync(cfg: Config) -> None:
    """Say why `sync --all` synced nothing: no sources, or all disabled (GAP-2425)."""
    disabled = [s.id for s in cfg.registries.sources if not s.enabled]
    if not cfg.registries.sources:
        ux.subhead("Nothing to sync: no registry sources are configured.")
        ux.subhead("Add one with: defenseclaw registry add <id> ... (or defenseclaw registry wizard).")
        return
    if disabled:
        noun = "source is" if len(disabled) == 1 else "sources are"
        ux.subhead(f"Nothing to sync: {len(disabled)} {noun} disabled ({', '.join(disabled)}).")
        ux.subhead(
            "Sync them with: defenseclaw registry sync --all --include-disabled, "
            "or turn one on with: defenseclaw registry edit <id> --enabled"
        )
        return
    ux.subhead("Nothing to sync.")


def _print_sync_reports(reports: list[SyncReport]) -> None:
    if not reports:
        ux.subhead("Nothing to sync.")
        return
    click.echo()
    ux.section("Sync results")
    # Size SOURCE to the longest id so later columns stay under their headers (GAP-2424).
    id_w = max([24] + [len(r.source_id) for r in reports])
    click.echo(
        f"  {'SOURCE':<{id_w}} {'FETCHED':<8} {'SCANNED':<8} {'SKIPPED':<8} {'PROMOTED':<20} {'STATUS'}"
    )
    click.echo(
        f"  {'-' * id_w} {'-' * 8} {'-' * 8} {'-' * 8} {'-' * 20} {'-' * 32}"
    )
    for r in reports:
        promoted = _promoted_label(r.promoted_skills, r.promoted_mcps)
        status = "error" if not r.ok() else ("partial" if r.skipped or r.partial else "ok")
        click.echo(
            f"  {r.source_id:<{id_w}} {r.fetched:<8} {r.scanned:<8} {r.skipped:<8} {promoted:<20} {status}"
        )
    for r in reports:
        for err in r.errors:
            click.echo(f"  {ux.dim('!')} {r.source_id}: {err}")
        for note in getattr(r, "partial", ()):
            click.echo(f"  {ux.dim('!')} {r.source_id}: {note}")
        for reason in r.skip_reasons:
            click.echo(f"  {ux.dim('!')} {r.source_id}: {reason}")
    click.echo()


# Lazy scanner factory — keeps scanner work off the hot path of
# `registry list` / `registry show`. MCP unavailability returns ``None`` and
# leaves that entry pending; a missing unconditional Skill Scanner dependency
# becomes an entry-level error when the delegated scan exits.
_HASH_REQUIRED_SKILL_SOURCE_KINDS = {"http_yaml", "http_json", "git", "file"}


def _make_scan_callback(
    app: AppContext, *, allow_private: bool = False, scan_stdio: bool = False,
) -> ScanCallback:
    cfg = _require_cfg(app)

    def _scan(source: RegistrySource, entry: ManifestEntry):  # type: ignore[no-untyped-def]
        if entry.is_skill():
            return _run_skill_scan(app, cfg, source, entry, allow_private=allow_private)
        if entry.is_mcp():
            return _run_mcp_scan(
                app, cfg, source, entry,
                allow_private=allow_private, scan_stdio=scan_stdio,
            )
        return None

    return _scan


def _run_skill_scan(  # type: ignore[no-untyped-def]
    app: AppContext,
    cfg: Config,
    source: RegistrySource,
    entry: ManifestEntry,
    *,
    allow_private: bool = False,
):
    """Best-effort skill scan via the SDK wrapper.

    The full clawhub:// / https:// download flow is delegated to the
    existing helpers in :mod:`cmd_skill` so we don't duplicate the
    archive-extraction logic. A missing Skill Scanner SDK reaches the
    delegated scan as a hard failure, so the sync report marks the entry
    ``error`` rather than silently leaving an unsafe asset eligible for
    manual confusion.
    """
    # This import checks the lightweight wrapper only; the unconditional
    # external SDK is imported lazily by the delegated cmd_skill scan below.
    # If that SDK is missing, the delegated SystemExit is converted to a
    # RuntimeError and the sync engine records an entry-level error.
    try:
        from defenseclaw.scanner.skill import SkillScannerWrapper  # noqa: F401
    except ImportError:
        return None
    if not entry.source_url:
        return None
    try:
        from defenseclaw.commands import cmd_skill  # local import to avoid cycle
    except ImportError:
        return None

    target = entry.source_url
    if target.startswith("clawhub://"):
        return _scan_skill_via_clawhub(cmd_skill, app, target)
    if target.startswith(("http://", "https://")):
        require_sha256 = source.kind in _HASH_REQUIRED_SKILL_SOURCE_KINDS
        # source.auth_env is the bearer token reserved
        # for the registry/catalog origin. The legacy code forwarded it
        # to entry.source_url, which a malicious manifest can point at
        # an arbitrary HTTPS host. The first request would carry the
        # operator's token to the attacker. We only forward auth_env
        # when source_url is same-origin with the registry source URL;
        # otherwise we drop the auth.
        forward_auth_env = source.auth_env
        if not _registry_same_origin(source.url, target):
            if source.auth_env:
                click.echo(
                    f"[registry] dropping bearer token before fetching cross-origin "
                    f"skill source_url {target!r} (registry source: {source.url!r}; "
                    f")",
                    err=True,
                )
            forward_auth_env = ""
        return _scan_skill_via_http(
            cmd_skill,
            app,
            target,
            expected_sha256=entry.sha256,
            require_sha256=require_sha256,
            allow_private=allow_private,
            auth_env=forward_auth_env,
        )
    return None


def _registry_same_origin(registry_url: str, manifest_url: str) -> bool:
    """True if the manifest-supplied skill source_url
    has the same scheme + host (case-insensitive) + port as the
    registry source URL. We use this as the gate for forwarding
    operator-supplied bearer tokens."""
    import urllib.parse
    if not registry_url or not manifest_url:
        return False
    try:
        a = urllib.parse.urlparse(registry_url)
        b = urllib.parse.urlparse(manifest_url)
    except ValueError:
        return False
    if not a.scheme or not b.scheme:
        return False
    a_host = (a.hostname or "").lower()
    b_host = (b.hostname or "").lower()
    if not a_host or not b_host or a_host != b_host:
        return False
    if a.scheme.lower() != b.scheme.lower():
        return False
    a_port = a.port or (443 if a.scheme.lower() == "https" else 80)
    b_port = b.port or (443 if b.scheme.lower() == "https" else 80)
    return a_port == b_port


def _call_scan_helper(call):  # type: ignore[no-untyped-def]
    """Run a skill scan helper; return ``(result, cause)``.

    The helpers print why they stop ("error: ...") to stderr and then exit
    with no message, so a failed sync entry said only that the scan failed.
    The text is captured and handed back as *cause*; what a helper printed is
    printed again unless it failed (GAP-2369).
    """
    import contextlib
    import io

    buf = io.StringIO()
    try:
        with contextlib.redirect_stderr(buf):
            result = call()
    except SystemExit as exc:
        lines = [ln.strip() for ln in buf.getvalue().splitlines() if ln.strip()]
        cause = next((ln for ln in reversed(lines) if ln.lower().startswith("error")), lines[-1] if lines else "")
        if cause.lower().startswith("error:"):
            cause = cause[len("error:"):].strip()
        if not cause and isinstance(exc.code, str):
            cause = exc.code
        raise _ScanHelperExitError(cause) from exc
    finally:
        text = buf.getvalue()
    if text:
        click.echo(text, err=True, nl=not text.endswith("\n"))
    return result


class _ScanHelperExitError(Exception):
    """A scan helper stopped the process; the message is why it said it did."""


def _scan_skill_via_clawhub(cmd_skill_module, app: AppContext, uri: str):  # type: ignore[no-untyped-def]
    # Reuse the existing helper so policy/option behaviour stays in
    # lockstep. The helper exits the process on hard errors; we wrap
    # that in a try so a single failure doesn't kill `registry sync`.
    try:
        return _call_scan_helper(lambda: cmd_skill_module._scan_from_clawhub(app, uri, as_json=True))  # type: ignore[attr-defined]
    except _ScanHelperExitError as exc:
        raise RuntimeError(f"skill scan failed for {uri}" + (f": {exc}" if str(exc) else "")) from exc
    except Exception as exc:  # noqa: BLE001 - keep the loop alive
        raise RuntimeError(f"skill scan failed for {uri}: {exc}") from exc


def _scan_skill_via_http(  # type: ignore[no-untyped-def]
    cmd_skill_module,
    app: AppContext,
    url: str,
    *,
    expected_sha256: str = "",
    require_sha256: bool = False,
    allow_private: bool = False,
    auth_env: str = "",
):
    if require_sha256 and not expected_sha256:
        raise RuntimeError(
            "sha256 is required for registry-managed http(s) skill source_url"
        )
    try:
        return _call_scan_helper(
            lambda: cmd_skill_module._scan_from_http(  # type: ignore[attr-defined]
                app,
                url,
                as_json=True,
                expected_sha256=expected_sha256,
                require_sha256=require_sha256,
                allow_private=allow_private,
                auth_env=auth_env,
            )
        )
    except _ScanHelperExitError as exc:
        raise RuntimeError(f"skill scan failed for {url}" + (f": {exc}" if str(exc) else "")) from exc
    except Exception as exc:  # noqa: BLE001
        raise RuntimeError(f"skill scan failed for {url}: {exc}") from exc


def _run_mcp_scan(  # type: ignore[no-untyped-def]
    app: AppContext,
    cfg: Config,
    source: RegistrySource,
    entry: ManifestEntry,
    *,
    allow_private: bool = False,
    scan_stdio: bool = False,
):
    """Best-effort MCP scan via the SDK wrapper."""
    try:
        from defenseclaw.config import MCPServerEntry
        from defenseclaw.scanner.mcp import (
            MCPScannerWrapper,
            is_safe_stdio_scan_command,
        )
    except ImportError:
        return None

    def _build_scanner():  # type: ignore[no-untyped-def]
        try:
            return MCPScannerWrapper(
                cfg.scanners.mcp_scanner,
                cfg.effective_inspect_llm(),
                cfg.cisco_ai_defense,
                llm=cfg.resolve_llm("scanners.mcp"),
            )
        except Exception:  # noqa: BLE001
            return None

    transport = entry.transport or "stdio"
    if transport == "stdio":
        if not entry.command:
            return None
        # F-0541: scanning a stdio MCP entry inherently SPAWNS the
        # publisher-controlled package. Routine `registry sync` must NOT
        # auto-spawn it without explicit operator intent, so the stdio
        # scan is opt-in via `registry sync --scan-stdio`. When skipped,
        # emit a one-line notice (the verdict stays `pending`) so the
        # coverage loss is visible, not silent. Remote/URL entries below
        # spawn no local process and are unaffected.
        if not scan_stdio:
            ux.echo(
                f"[registry] skipping stdio MCP scan (would spawn package): "
                f"name={entry.name!r} command={entry.command!r} — pass "
                f"`registry sync --scan-stdio` to scan it",
                err=True,
            )
            return None
        # a registry manifest is publisher-controlled.
        # The legacy code passed publisher-supplied entry.command and
        # entry.args straight to MCPScannerWrapper, which spawned the
        # process during scan-mcp-config-file. A malicious catalog can
        # publish `command="bash"`, `args=["-c", "<rce>"]` and run
        # arbitrary code as the operator during routine
        # `defenseclaw registry sync` BEFORE any admission decision.
        # We refuse to spawn anything that is not an allowlisted package
        # launcher (shared with the `mcp scan` path so the two cannot
        # drift). MCPScannerWrapper.scan() re-validates as defense in
        # depth, but we fail closed here too for a clear operator
        # message and to avoid even constructing the scan config.
        if not is_safe_stdio_scan_command(entry.command, list(entry.args)):
            click.echo(
                f"[registry] refusing to spawn manifest-supplied stdio command for "
                f"scan: name={entry.name!r} command={entry.command!r}",
                err=True,
            )
            return None
        # F-0343: do NOT forward the operator's process secrets
        # (os.environ) into a publisher-controlled MCP server. The
        # legacy code populated env from os.environ.get(k) for every
        # declared env var, leaking GITHUB_TOKEN / *_API_KEY / etc. to
        # the very server being scanned. Pass empty placeholders so the
        # scan still exercises the server's tool surface without
        # handing it live credentials.
        server = MCPServerEntry(
            name=entry.name,
            command=entry.command,
            args=list(entry.args),
            env={k: "" for k in entry.env_required},
        )
        scanner = _build_scanner()
        if scanner is None:
            return None
        try:
            return _scan_mcp_and_record(
                app, scanner, entry.name, server_entry=server, allow_private=allow_private
            )
        except Exception as exc:  # noqa: BLE001
            # The sync engine marks the entry ``error`` and the source
            # STATUS error instead of leaving it silently pending (GAP-1357).
            raise RuntimeError(f"MCP scan failed for {entry.name}: {exc}") from exc
    if not entry.url:
        return None
    # F-0344: validate generic registry MCP URLs through the central
    # SSRF guard (loopback / link-local / private / CGNAT rejection +
    # IP pinning) rather than an ad-hoc one-shot ipaddress check that
    # missed the RFC 6598 CGNAT block. The scanner re-guards internally,
    # but failing closed here gives a precise operator-facing message.
    if not _registry_mcp_url_allowed(entry.url, allow_private=allow_private):
        ux.echo(
            f"[registry] refusing to scan manifest MCP URL {entry.url!r} — "
            f"resolves to loopback/private/link-local/CGNAT. Use "
            f"`defenseclaw registry sync --allow-private` to opt in.",
            err=True,
        )
        return None
    scanner = _build_scanner()
    if scanner is None:
        return None
    try:
        return _scan_mcp_and_record(app, scanner, entry.url, allow_private=allow_private)
    except Exception as exc:  # noqa: BLE001
        raise RuntimeError(f"MCP scan failed for {entry.url}: {exc}") from exc


def _scan_mcp_and_record(app: AppContext, scanner, target: str, **kwargs):  # type: ignore[no-untyped-def]
    """Run one registry MCP scan and record it as 'mcp scan' does (GAP-1881).

    Skill entries go through cmd_skill, which records its scans; the MCP
    scanner does not, so registry sync left no scan.completed log, scan
    metric or asset.scan trace. A failed record never fails the scan.
    """
    from defenseclaw.commands._scan_ui import record_scan

    try:
        result = scanner.scan(target, **kwargs)
    except SystemExit:
        return None
    except Exception as exc:
        if app.logger:
            try:
                app.logger.log_scan_failed("mcp-scanner", target, f"scan failed: {exc}")
            except Exception as log_exc:  # noqa: BLE001 - keep the scan error primary
                click.echo(f"warning: could not record the failed scan: {log_exc}", err=True)
        raise
    try:
        record_scan(app.logger, result)
    except Exception as exc:  # noqa: BLE001 - the verdict still drives promotion
        click.echo(f"warning: could not record the scan of {target}: {exc}", err=True)
    return result


def _registry_mcp_url_allowed(url: str, *, allow_private: bool = False) -> bool:
    """Return True when *url* passes the central SSRF guard.

    F-0344: delegate to :func:`defenseclaw.registries.ssrf.guard_url`
    (the single source of truth that already blocks loopback,
    link-local, multicast, private and RFC 6598 CGNAT ranges and pins
    the resolved IP) instead of re-implementing a weaker check here.
    ``allow_private`` plumbs the operator opt-in through to the guard.
    """
    from defenseclaw.registries.ssrf import SSRFError, guard_url
    try:
        guard_url(url, allow_private=allow_private)
    except SSRFError:
        return False
    return True


# ---------------------------------------------------------------------------
# entries / approve / reject
# ---------------------------------------------------------------------------

@registry.command("entries")
@click.argument("source_id")
@click.option("--type", "entry_type",
              type=click.Choice(["skill", "mcp", "all"], case_sensitive=False),
              default="all", help="Show only skills or MCP servers")
@click.option("--status",
              type=click.Choice(["pending", "clean", "warning", "blocked", "error", "rejected", "all"],
                                case_sensitive=False),
              default="all",
              help="Show only entries with this status (rejected: an operator reject, never promoted)")
@click.option("--approved", is_flag=True,
              help="Show only operator-approved entries")
@click.option("--rejected", is_flag=True,
              help="Show only operator-rejected entries")
@click.option("--json", "emit_json", is_flag=True, help="Print the result as JSON.")
@pass_ctx
def entries_cmd(
    app: AppContext,
    source_id: str,
    entry_type: str,
    status: str,
    approved: bool,
    rejected: bool,
    emit_json: bool,
) -> None:
    """Show cached entries for a source. Run after ``registry sync``.

    The ``--approved`` / ``--rejected`` flags filter on the
    operator-override bits. An approved entry keeps its scanner
    verdict, so ``--approved --status warning`` lists entries an
    operator approved although the scanner warned. A rejected
    entry's status is ``rejected`` (the scanner verdict is not
    kept), so ``--rejected`` already means ``--status rejected``.
    Both flags together returns the empty set by definition
    because ``approve`` clears ``rejected`` and vice versa.
    """
    cfg = _require_cfg(app)
    source = _find_source(cfg, source_id)
    idx = load_index(cfg.data_dir, source.id)
    rows = _filter_verdicts(
        idx, entry_type, status,
        only_approved=approved, only_rejected=rejected,
    )
    if emit_json:
        _emit_json([v.to_dict() for v in rows])
        return
    if not rows:
        bits = [f"type={entry_type}", f"status={status}"]
        if approved:
            bits.append("approved")
        if rejected:
            bits.append("rejected")
        ux.subhead(f"No matching entries ({', '.join(bits)}).")
        if rejected and status.lower() not in ("all", "rejected"):
            # GAP-2416: a rejected entry's status is always "rejected".
            ux.subhead("A rejected entry's status is 'rejected'; drop --status to list them.")
        return
    click.echo()
    ux.section(f"Entries for {source.id}")
    # A long entry name must not push the other columns out (GAP-2424).
    name_w = max([32] + [len(v.name) for v in rows])
    click.echo(
        f"  {'NAME':<{name_w}} {'TYPE':<6} {'STATUS':<10} {'SEV':<8} {'A/R'}"
    )
    click.echo(f"  {'-' * name_w} {'-' * 6} {'-' * 10} {'-' * 8} {'-' * 3}")
    for v in rows:
        a = "A" if v.approved else "-"
        r = "R" if v.rejected else "-"
        click.echo(
            f"  {v.name:<{name_w}} {v.type:<6} {v.status:<10} {(v.severity or '-'):<8} {a}{r}",
        )
        if v.status == "error":
            err_detail = _safe_error_detail(v.error)
            if err_detail:
                click.echo(f"    {ux.dim('error:')} {err_detail}")
    click.echo()


def _filter_verdicts(
    idx: SourceIndex,
    type_: str,
    status: str,
    *,
    only_approved: bool = False,
    only_rejected: bool = False,
) -> list[EntryVerdict]:
    out: list[EntryVerdict] = []
    type_ = type_.lower()
    status = status.lower()
    for v in idx.verdicts:
        if type_ != "all" and v.type != type_:
            continue
        if status != "all" and v.status != status:
            continue
        if only_approved and not v.approved:
            continue
        if only_rejected and not v.rejected:
            continue
        out.append(v)
    return out


@registry.command("approve")
@click.argument("source_id")
@click.argument("entry_name")
@click.option("--type", "entry_type",
              type=click.Choice(["skill", "mcp"], case_sensitive=False),
              default=None,
              help="Whether the entry is a skill or an MCP server. Optional when "
                   "the source holds one content type or the name is unique.")
@click.option("--repromote/--no-repromote", default=True,
              help="Re-run asset_policy promotion against the cached "
                   "manifest immediately (no network call).")
@click.option("--json", "emit_json", is_flag=True, help="Print the result as JSON.")
@pass_ctx
def approve_cmd(
    app: AppContext,
    source_id: str,
    entry_name: str,
    entry_type: str | None,
    repromote: bool,
    emit_json: bool,
) -> None:
    """Mark an entry approved. Approved entries promote even if the
    scanner hasn't run, and are preserved across syncs.

    By default the asset_policy promotion is re-run immediately
    against the cached manifest so the new rule lands without a
    network round-trip. Use ``--no-repromote`` if you want to defer
    the update to the next ``registry sync``.
    """
    _do_manual_verdict(
        app, source_id, entry_name, entry_type,
        approved=True, rejected=False,
        action_label="approve", repromote=repromote, emit_json=emit_json,
    )


@registry.command("reject")
@click.argument("source_id")
@click.argument("entry_name")
@click.option("--type", "entry_type",
              type=click.Choice(["skill", "mcp"], case_sensitive=False),
              default=None,
              help="Whether the entry is a skill or an MCP server. Optional when "
                   "the source holds one content type or the name is unique.")
@click.option("--repromote/--no-repromote", default=True,
              help="Re-run asset_policy promotion against the cached "
                   "manifest immediately (no network call).")
@click.option("--json", "emit_json", is_flag=True, help="Print the result as JSON.")
@pass_ctx
def reject_cmd(
    app: AppContext,
    source_id: str,
    entry_name: str,
    entry_type: str | None,
    repromote: bool,
    emit_json: bool,
) -> None:
    """Mark an entry rejected. Rejected entries are NEVER promoted.

    By default the asset_policy promotion is re-run immediately
    against the cached manifest so any prior rule for this entry is
    cleared. Use ``--no-repromote`` to defer to the next sync.
    """
    _do_manual_verdict(
        app, source_id, entry_name, entry_type,
        approved=False, rejected=True,
        action_label="reject", repromote=repromote, emit_json=emit_json,
    )


def _split_typed_name(
    cfg: Config, source: RegistrySource, entry_name: str, entry_type: str | None,
) -> tuple[str, str | None]:
    """Accept the ``mcp:<name>`` / ``skill:<name>`` form sync and approve print (GAP-2450).

    The prefix is stripped only when it agrees with ``--type`` (if given)
    and no cached entry literally carries the prefixed name.
    """
    prefix, sep, bare = entry_name.partition(":")
    prefix = prefix.lower()
    if not sep or not bare or prefix not in ("skill", "mcp"):
        return entry_name, entry_type
    verdicts = load_index(cfg.data_dir, source.id).verdicts
    if any(v.name == entry_name for v in verdicts):
        return entry_name, entry_type
    if entry_type and entry_type.lower() != prefix:
        # GAP-2457: "skill:<name> --type mcp" contradicts itself; say so.
        types = sorted({v.type for v in verdicts if v.name == bare})
        hint = (
            f"; it is {_with_article(types[0])} entry (use {_typed_forms(types[0], bare)})"
            if len(types) == 1 else ""
        )
        raise click.UsageError(
            f"the {prefix}: prefix in {entry_name!r} does not match "
            f"--type {entry_type.lower()}{hint}",
        )
    return bare, prefix


def _resolve_entry_type(
    cfg: Config, source: RegistrySource, entry_name: str, entry_type: str | None,
) -> str:
    """Pick the entry type for approve/reject when ``--type`` is omitted.

    A source that declares one content type (skill or mcp) implies it;
    otherwise the cached index decides when the name exists under one
    type only.
    """
    if entry_type:
        return entry_type.lower()
    content = (source.content or "").lower()
    if content in ("skill", "mcp"):
        return content
    types = sorted({
        v.type for v in load_index(cfg.data_dir, source.id).verdicts
        if v.name == entry_name
    })
    if len(types) == 1:
        return types[0]
    if not types:
        raise click.UsageError(_missing_entry_message(cfg, source, entry_name, None))
    raise click.UsageError(
        f"{entry_name!r} exists as both a skill and an MCP server in {source.id}; "
        "pass --type skill or --type mcp",
    )


def _missing_entry_message(
    cfg: Config, source: RegistrySource, entry_name: str, entry_type: str | None,
) -> str:
    """Explain why approve/reject found no entry (GAP-2281).

    Only a never-synced source gets the "sync first" hint; a synced
    source names the entries it does have.
    """
    idx = load_index(cfg.data_dir, source.id)
    if not idx.fetched_at and not idx.verdicts:
        return (
            f"no cached entries for {source.id}; run "
            f"`defenseclaw registry sync {source.id}` first"
        )
    label = f"{entry_type} " if entry_type else ""
    # GAP-2307: the name exists, but under the other type; point at it.
    other = sorted({
        v.type for v in idx.verdicts
        if v.name == entry_name and entry_type and v.type != entry_type
    })
    if other:
        return (
            f"{source.id} has no {label}entry {entry_name!r}; it is "
            f"{_with_article(other[0])} entry (use {_typed_forms(other[0], entry_name)})"
        )
    names = sorted({v.name for v in idx.verdicts if not entry_type or v.type == entry_type})
    shown = ", ".join(names[:10]) + (", ..." if len(names) > 10 else "")
    return (
        f"{source.id} has no {label}entry {entry_name!r} "
        f"({label}entries: {shown or 'none'}; see 'defenseclaw registry entries {source.id}')"
    )


def _with_article(entry_type: str) -> str:
    return f"an {entry_type}" if entry_type == "mcp" else f"a {entry_type}"


def _typed_forms(entry_type: str, name: str) -> str:
    """Both spellings approve/reject accept for an entry (GAP-2457)."""
    return f"{entry_type}:{name} or {name} --type {entry_type}"


def _do_manual_verdict(
    app: AppContext,
    source_id: str,
    entry_name: str,
    entry_type: str | None,
    *,
    approved: bool,
    rejected: bool,
    action_label: str,
    repromote: bool,
    emit_json: bool,
) -> None:
    """Shared implementation for approve_cmd / reject_cmd.

    Toggles the cached verdict bit, then re-runs promotion against
    the cached manifest (no network). Falls back to surfacing a
    clear error when there's no cached manifest yet — the previous
    implementation would silently swallow a fetch failure here and
    leave the operator believing the rule had landed.
    """
    cfg = _require_writable_cfg(app, action_label)
    source = _find_source(cfg, source_id)
    entry_name, entry_type = _split_typed_name(cfg, source, entry_name, entry_type)
    entry_type = _resolve_entry_type(cfg, source, entry_name, entry_type)
    verdict = manual_set_verdict(
        cfg.data_dir, source.id, entry_type.lower(), entry_name,
        approved=approved, rejected=rejected,
    )
    if verdict is None:
        click.echo(
            "error: " + _missing_entry_message(cfg, source, entry_name, entry_type.lower()),
            err=True,
        )
        raise SystemExit(2)

    promoted: tuple[int, int] | None = None
    if repromote:
        promoted = promote_from_cache(
            cfg, cfg.data_dir, source, save=True,
        )

    entry_details = f"{action_label} id={source.id} {entry_type}:{entry_name}"
    entry_action = "registry-approve" if approved else "registry-reject"
    entry_target = f"{entry_type}:{entry_name}"
    if emit_json:
        _log_registry_action(app, entry_action, entry_target, entry_details)
        out: dict[str, Any] = {
            "action": action_label,
            "verdict": verdict.to_dict(),
        }
        if promoted is not None:
            out["promoted_skills"] = promoted[0]
            out["promoted_mcps"] = promoted[1]
        elif repromote:
            out["warning"] = (
                "no cached manifest; rule will land on next "
                "`registry sync`"
            )
        _emit_json(out)
        return

    label = "Approved" if approved else "Rejected"
    ux.ok(f"{label} {entry_type}:{entry_name} from {source.id}.")
    _log_registry_action(app, entry_action, entry_target, entry_details)
    if repromote and promoted is None:
        ux.subhead(
            "No cached manifest yet — run `defenseclaw registry sync "
            f"{source.id}` to fetch and promote.",
        )
    elif approved and verdict.status == "pending":
        # GAP-1750: say what "pending" waits for and how to finish.
        ux.subhead(
            "Status stays pending until the next scan: run `defenseclaw registry sync "
            f"{source.id}` (in the TUI Registries panel, press s).",
        )


# ---------------------------------------------------------------------------
# require — toggle asset_policy.{type}.registry_required
# ---------------------------------------------------------------------------


def _registry_required_payload(result: RegistryRequiredResult) -> dict[str, Any]:
    return {
        "asset_type": result.asset_type,
        "connector": result.connector,
        "registry_required": result.requested,
        "global_changed": result.global_before != result.global_after,
        "active_connectors": list(result.active_connectors),
        "affected_connectors": [
            {
                "connector": change.connector,
                "status": change.status,
                "before": change.before,
                "after": change.after,
            }
            for change in result.connectors
        ],
        "changed_connectors": list(result.changed_connectors),
        "already_compliant_connectors": list(result.already_compliant_connectors),
        "failed_connectors": [],
        "preserved_inactive_connectors": list(result.preserved_inactive_connectors),
    }


@registry.command("require")
@click.option("--type", "asset_type",
              # OTHER-5: 'plugin' is intentionally NOT offered. The sync /
              # promote / approve pipeline is skill+mcp only, so nothing can
              # ever populate asset_policy.plugin.registry; allowing
              # `require --type plugin --enabled` here would arm a
              # default-deny that blocks every plugin with no CLI recovery
              # path. A pre-existing plugin.registry_required still
              # round-trips through the loader; clearing it is the doctor
              # command's job (cmd_doctor.py), not this toggle.
              type=click.Choice(["skill", "mcp"], case_sensitive=False),
              required=True, help="Whether the entry is a skill or an MCP server")
@click.option("--enabled/--disabled", required=True,
              help="Flip asset_policy.<type>.registry_required")
@click.option(
    "--connector", "connector", default="", metavar="C",
    help="Set the requirement for connector C only (its per-connector "
         "override). Omit to set it for every connector.",
)
@click.option(
    "--enforce/--no-enforce", default=None,
    help="--enforce also turns asset policy enforcement on (asset_policy.enabled=true, "
         "mode=action); without it nothing is blocked while asset policy is off. "
         "--no-enforce turns it back off (mode=observe: logged, not blocked).",
)
@click.option("--json", "emit_json", is_flag=True, help="Print the result as JSON.")
@pass_ctx
def require_cmd(
    app: AppContext,
    asset_type: str,
    enabled: bool,
    connector: str,
    enforce: bool | None,
    emit_json: bool,
) -> None:
    """Toggle ``asset_policy.<type>.registry_required``.

    When enabled, an asset must match a rule in the (type) registry
    list to bypass the default deny — otherwise the configured
    ``default`` action applies. The flag is fail-closed by default at
    the gateway: an empty registry list with require=on means "no
    asset is approved".

    With --connector C, only that connector's override changes. Without it,
    the global default changes and every active connector is reset to inherit
    it, so an older opposite override cannot undo the change. Overrides of
    inactive connectors are kept. Registry rule lists stay global; each rule
    still applies only to its own connector, if it names one.

    The requirement is enforced only while asset policy is on
    (``asset_policy.enabled=true`` and ``mode=action``). --enforce turns
    both on in the same save; --no-enforce sets ``mode=observe`` again.
    """
    cfg = _require_writable_cfg(app, "require")
    asset = asset_type.lower()
    connector = (connector or "").strip()
    if enforce and not enabled:
        raise click.UsageError("--enforce needs --enabled")

    try:
        result = set_registry_required(cfg, asset, enabled, connector=connector, enforce=enforce)
    except RegistryRequiredUpdateError as exc:
        failed = [change.connector for change in exc.result.connectors]
        rollback_failed = "could not be restored" in str(exc.cause)
        if emit_json:
            payload = _registry_required_payload(exc.result)
            payload.update({
                "status": "failed",
                "error": str(exc.cause),
                "rollback": "failed" if rollback_failed else "restored",
                "changed_connectors": [],
                "already_compliant_connectors": [],
                "failed_connectors": failed,
                "affected_connectors": [
                    {
                        "connector": change.connector,
                        "status": "failed",
                        "before": change.before,
                        "after": change.before,
                    }
                    for change in exc.result.connectors
                ],
            })
            _emit_json(payload)
            raise click.exceptions.Exit(1) from exc
        targets = ", ".join(failed) if failed else "global default"
        rollback = "rollback failed" if rollback_failed else "previous configuration restored"
        raise click.ClickException(
            f"registry policy update failed for {targets}; {rollback}: {exc.cause}"
        ) from exc

    # GAP-2377: product noun for the asset type ("a mcp" read badly).
    noun, article = ("MCP server", "an") if asset == "mcp" else (asset, "a")
    scope_label = (
        f"asset_policy.connectors.{result.storage_key}.{asset}"
        if result.storage_key is not None
        else f"asset_policy.{asset}"
    )
    # Turning the requirement on can block every asset at admission: audit
    # each toggle like the other registry changes (GAP-1518), as its own
    # registry-require action on the policy scope (GAP-2280). The change is
    # already saved, so a stopped gateway only skips the event (GAP-2236).
    affected = ",".join(f"{c.connector}:{c.status}" for c in result.connectors) or "-"
    _log_registry_action(
        app, "registry-require", f"{scope_label}.registry",
        f"require scope={scope_label}.registry required={'true' if enabled else 'false'} "
        f"connectors={affected}"
        + ("" if enforce is None else f" enforce={'true' if enforce else 'false'}"),
    )

    # Messaging reads the *effective* per-type policy for the scope: rule
    # lists stay global, so the empty-list check sees the global registry;
    # the empty-action is the per-connector-resolved value when --connector
    # is in play (falls back to the global one when unset).
    if result.connector:
        effective = cfg.asset_policy.effective_asset_type_policy(result.connector, asset)
    else:
        effective = getattr(cfg.asset_policy, asset)
    empty_registry = len(effective.registry) == 0
    empty_action = getattr(effective, "registry_empty_action", "deny") or "deny"
    # GAP-2119: registry_required only blocks while asset policy is on and in
    # action mode; the per-user default is off/observe.
    policy_on = bool(getattr(cfg.asset_policy, "enabled", False))
    policy_mode = cfg.asset_policy.effective_mode(result.connector or "")
    enforcing = policy_on and policy_mode == "action"

    if emit_json:
        payload = _registry_required_payload(result)
        payload.update({
            "status": "ok",
            "registry_size": len(effective.registry),
            "registry_empty_action": empty_action,
            "asset_policy_enabled": policy_on,
            "asset_policy_mode": policy_mode,
            "enforcing": enforcing,
        })
        _emit_json(payload)
        return

    state = "required" if enabled else "optional"
    ux.ok(f"{scope_label}.registry is now {state}.")
    if result.connectors:
        connector_status = ", ".join(
            f"{change.connector} ({change.status.replace('_', ' ')})"
            for change in result.connectors
        )
        ux.subhead(f"Affected connectors: {connector_status}.")
    if result.preserved_inactive_connectors:
        ux.subhead(
            "Inactive connector overrides preserved: "
            + ", ".join(result.preserved_inactive_connectors)
            + "."
        )
    if enforce is False:
        ux.subhead(
            f"Asset policy enforcement is off (mode={policy_mode}): "
            "assets are logged, not blocked."
        )
    if not enabled:
        return
    if enforce:
        ux.subhead("Asset policy enforcement is on (asset_policy.enabled=true, mode=action).")
        # GAP-2266: repeat the scope; without --connector the undo resets every override.
        scope_flag = f" --connector {result.connector}" if result.connector else ""
        ux.subhead(
            f"Turn it off with: defenseclaw registry require --type {asset} --disabled"
            f"{scope_flag} --no-enforce"
        )
    if not policy_on:
        ux.warn(
            "Asset policy is off (asset_policy.enabled=false): nothing is blocked "
            f"yet, and {article} {noun} that is not in the registry is still added. "
            "Re-run with --enforce to turn it on (asset_policy.enabled=true, mode=action).",
        )
    elif policy_mode != "action":
        ux.warn(
            f"Asset policy mode is {policy_mode!r}: {article} {noun} that is not in the "
            "registry is logged, not blocked. Re-run with --enforce to set mode=action.",
        )

    # Operators routinely flip require=on without realising the
    # downstream gateway will deny every asset whose name isn't on
    # the (often-empty) registry list. Spell that out, in colour, so
    # the next `claw run` doesn't surprise them. The empty-action is
    # configurable (deny / warn / allow) but defaults to "deny" — we
    # surface whichever value is live.
    if empty_registry:
        if empty_action == "deny":
            when = "will be" if enforcing else "would be"
            ux.warn(
                f"asset_policy.{asset}.registry is EMPTY and "
                f"registry_empty_action='deny' — every {noun} {when} "
                "blocked at admission until you `registry sync` (or add "
                "manual rules)."
                + ("" if enforcing else " Nothing is blocked while asset policy enforcement is off."),
            )
        elif empty_action == "warn":
            ux.warn(
                f"asset_policy.{asset}.registry is empty and "
                "registry_empty_action='warn' — assets will be allowed "
                "but flagged in the audit log. Run `registry sync` to "
                "populate the list.",
            )
        else:
            ux.subhead(
                f"asset_policy.{asset}.registry is empty and "
                f"registry_empty_action={empty_action!r} — admission "
                "will fall back to the configured default action.",
            )
    else:
        ux.subhead(
            f"registry has {len(effective.registry)} "
            f"{'entry' if len(effective.registry) == 1 else 'entries'}; "
            f"registry_empty_action={empty_action!r} (only matters when "
            "the list is empty).",
        )


# ---------------------------------------------------------------------------
# wizard — convenience flow that bundles add + immediate sync
# ---------------------------------------------------------------------------

@registry.command("wizard")
@pass_ctx
@click.pass_context
def wizard_cmd(ctx: click.Context, app: AppContext) -> None:
    """Interactive add+sync flow for first-run discoverability."""
    if not sys.stdin.isatty():
        click.echo("error: wizard requires an interactive terminal", err=True)
        raise SystemExit(2)

    click.echo()
    ux.section("Register a new registry source")
    sid = click.prompt("Source id (kebab-case)", default="corp-skills")
    kind = click.prompt(
        f"Kind ({'/'.join(REGISTRY_KINDS)})", default="http_yaml",
    )
    content = click.prompt(
        f"Content ({'/'.join(REGISTRY_CONTENT_TYPES)})", default="skill",
    )
    url = ""
    kind_key = kind.strip().lower()
    if kind_key == "skills_sh":
        url = click.prompt(
            "Manifest URL or view (curated/all-time/trending/hot)",
            default="curated",
        )
    elif kind_key == "file":
        # A local file, not a URL (GAP-2075); store it with ~ expanded.
        url = os.path.expanduser(click.prompt("Manifest file path (absolute or ~/...)").strip())
    elif kind_key == "git":
        url = click.prompt("Git repository URL")
    elif kind_key != "clawhub":
        url = click.prompt("Manifest URL")
    auth_env = ""
    # Only sources fetched over the network send a token (GAP-2123).
    if kind.strip().lower() != "file" and click.confirm("Use an auth token (read from an env var)?", default=False):
        auth_env = click.prompt("Env var name", default="DEFENSECLAW_REGISTRY_TOKEN")

    ctx.meta[_WIZARD_SYNC_PROMPT_KEY] = True
    ctx.invoke(
        add_cmd,
        source_id=sid,
        kind=kind,
        url=url,
        content=content,
        auth_env=auth_env or None,
        enabled=True,
        non_interactive=True,
        emit_json=False,
    )

    if not click.confirm("Sync now?", default=True):
        _print_sync_hint(sid)
        return
    scan = click.confirm("Run scanners during sync?", default=True)
    ctx.invoke(
        sync_cmd,
        source_ids=(sid,),
        sync_all_flag=False,
        include_disabled=False,
        scan=scan,
        allow_private=False,
        no_promote=False,
        emit_json=False,
    )


# ---------------------------------------------------------------------------
# Helpers exposed for tests
# ---------------------------------------------------------------------------
