"""Shared admission evaluation helpers for Python CLI paths.

These helpers mirror the Go gateway/watcher admission (policies/rego/
admission.rego and internal/policy), reading only config.yaml:

1. The operator block list (asset_policy.<type>.denied) overrides everything.
2. Asset policy can block denied/unregistered/default-denied assets.
3. The operator allow list (asset_policy.<type>.allowed) skips scan and
   enforcement after asset policy; an allow pinned to a source path only
   matches that path.
4. The first-party allow list (admission.<type>.first_party_allow_list) may
   bypass scan when admission.<type>.allow_list_bypass_scan is on.
5. If no scan result exists yet, admission.<type>.scan_on_install decides
   whether scanning is required.
6. Once a scan result exists, the compiled admission action for the
   severity (scanner override, then severity action) decides whether the
   result is rejected, allowed, or only warned. A severity nothing covers
   fails closed.
"""

from __future__ import annotations

import functools
import json
import os
import unicodedata
from dataclasses import dataclass, field, replace
from typing import Any

from defenseclaw import connector_paths
from defenseclaw.config import AdmissionFirstParty, SeverityAction
from defenseclaw.enforce._asset_name_fold import FOLD_RUNS


@dataclass(frozen=True)
class AdmissionDecision:
    verdict: str
    reason: str
    action: SeverityAction = field(default_factory=SeverityAction)
    source: str = ""
    # GAP-2390: in asset-policy observe mode, what action mode would have
    # refused (reason and ``<source>-observe``). Empty when nothing was observed.
    observed_reason: str = ""
    observed_source: str = ""


@dataclass(frozen=True)
class CompiledAdmission:
    """``admission:`` compiled for one asset type (Go policy.CompiledAdmission).

    ``actions`` and ``scanner_overrides`` values are ``(SeverityAction, allow)``
    pairs, where ``allow`` marks the ``allow`` shorthand (verdict allowed
    rather than warning)."""

    scan_on_install: bool = True
    allow_list_bypass_scan: bool = True
    actions: dict[str, tuple[SeverityAction, bool]] = field(default_factory=dict)
    scanner_overrides: dict[str, dict[str, tuple[SeverityAction, bool]]] = field(default_factory=dict)
    first_party_allow: dict[str, list[str]] = field(default_factory=dict)
    source: str = "builtin"
    # Where each field came from ("config:admission.<layer>.<field>" or
    # "builtin"), for ``config get --effective``; ``source`` stays the label
    # of the actions.
    field_sources: dict[str, str] = field(default_factory=dict)
    # Keep configured entries in order so a match can explain which entry
    # won. The marker map also serves callers that display effective config.
    first_party_entries: dict[str, list[AdmissionFirstParty]] = field(default_factory=dict)


ADMISSION_SEVERITY_ORDER = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")

_QUARANTINE = SeverityAction(file="quarantine", runtime="disable", install="block")
_BLOCK = SeverityAction(file="none", runtime="disable", install="block")
_WARN = SeverityAction(file="none", runtime="enable", install="none")
_FAIL_CLOSED = (_BLOCK, False)

_SHORTHANDS = {
    "block": (_BLOCK, False),
    "quarantine": (_QUARANTINE, False),
    "warn": (_WARN, False),
    "allow": (_WARN, True),
}


def action_blocks(action: SeverityAction) -> bool:
    """Whether an admission action refuses the asset (Go
    ``CompiledAction.blocks``, admission.rego ``_should_reject``): install
    block, runtime disable or file quarantine. A quarantine alone is a
    refusal, never a warning (GAP-1442)."""
    return action.install == "block" or action.runtime == "disable" or action.file == "quarantine"


def triple_shorthand(triple: Any) -> str:
    """The shorthand a config ``{install, file, runtime}`` triple spells, or
    "" when it matches none. ``allow`` shares ``warn``'s triple, so it reads
    back as ``warn``, as :func:`action_label` does."""
    if not isinstance(triple, dict):
        return ""
    for name, (action, _allow) in _SHORTHANDS.items():
        if (triple.get("install"), triple.get("file"), triple.get("runtime")) == (
            action.install, action.file, action.runtime,
        ):
            return name
    return ""


def shorthand_fields(value: Any) -> dict[str, str] | None:
    """The ``{install, file, runtime}`` fields an action shorthand stands for,
    or None when *value* is no shorthand or one the fields cannot spell
    (``allow`` also skips the scan verdict, which a mapping cannot say)."""
    if not isinstance(value, str):
        return None
    name = value.strip().lower()
    if name not in _SHORTHANDS or name == "allow":
        return None
    action, _allow = _SHORTHANDS[name]
    return {"install": action.install, "file": action.file, "runtime": action.runtime}


def action_label(action: tuple[SeverityAction, bool]) -> object:
    """A compiled action as config.yaml writes it: its shorthand, else the
    ``{install, file, runtime}`` triple."""
    for name, value in _SHORTHANDS.items():
        if value == action:
            return name
    triple, _ = action
    return {"install": triple.install, "file": triple.file, "runtime": triple.runtime}


def _builtin_admission(target_type: str) -> CompiledAdmission:
    """The admission defaults that shipped in policies/rego/data.json up to 1.0."""
    actions = {
        "CRITICAL": (_QUARANTINE, False), "HIGH": (_QUARANTINE, False),
        "MEDIUM": (_WARN, False), "LOW": (_WARN, False), "INFO": (_WARN, False),
    }
    first_party: dict[str, list[str]] = {}
    if target_type == "skill":
        # F-0541/F-0902: markers are specific to the asset's own directory and
        # home-anchored, never a broad parent like ``.defenseclaw``.
        first_party["codeguard"] = [
            ".openclaw/workspace/skills/codeguard",
            ".openclaw/skills/codeguard",
            ".zeptoclaw/skills/codeguard",
            ".claude/skills/codeguard",
        ]
    elif target_type == "mcp":
        actions["MEDIUM"] = (_QUARANTINE, False)
        actions["LOW"] = (SeverityAction(file="none", runtime="disable", install="none"), False)
    elif target_type == "plugin":
        actions["HIGH"] = (_QUARANTINE, False)
        first_party["defenseclaw"] = [
            ".openclaw/extensions/defenseclaw",
            ".zeptoclaw/extensions/defenseclaw",
            ".claude/extensions/defenseclaw",
            ".codex/extensions/defenseclaw",
            ".config/amp/plugins/defenseclaw.ts",
        ]
    return CompiledAdmission(actions=actions, first_party_allow=first_party)


def _compile_action(raw: Any) -> tuple[SeverityAction, bool] | None:
    if isinstance(raw, str):
        return _SHORTHANDS.get(raw.strip().lower())
    if isinstance(raw, dict):
        return (
            SeverityAction(
                file=str(raw.get("file") or "none"),
                runtime="disable" if str(raw.get("runtime") or "") == "disable" else "enable",
                install=str(raw.get("install") or "none"),
            ),
            False,
        )
    if isinstance(raw, SeverityAction):
        return raw, False
    return None


def _compile_action_map(raw: Any) -> dict[str, tuple[SeverityAction, bool]]:
    out: dict[str, tuple[SeverityAction, bool]] = {}
    for sev, value in (raw or {}).items() if isinstance(raw, dict) else ():
        action = _compile_action(value)
        if action is not None:
            out[str(sev).upper()] = action
    return out


def _severity_rank(sev: str) -> int:
    try:
        return len(ADMISSION_SEVERITY_ORDER) - ADMISSION_SEVERITY_ORDER.index(str(sev).strip().upper())
    except ValueError:
        return 0


#: The skill-scanner gate defaults (Go config.DefaultSkillScannerFailOnSeverity
#: and DefaultSkillScannerReviewQueueMin), which setup, the TUI and doctor show.
_DEFAULT_FAIL_ON_SEVERITY = "HIGH"
_DEFAULT_REVIEW_QUEUE_MIN = "MEDIUM"


def _derived_scanner_gate(fail_on: str, review_min: str) -> dict[str, tuple[SeverityAction, bool]]:
    """scanners.skill_scanner.fail_on_severity/review_queue_min as an action
    map: at or above the gate quarantine, [review, gate) warn, below allow.
    Unset values take the defaults, as Go's Effective* do."""
    fail_on = str(fail_on or "").strip() or _DEFAULT_FAIL_ON_SEVERITY
    review_min = str(review_min or "").strip() or _DEFAULT_REVIEW_QUEUE_MIN
    gate = _severity_rank(fail_on)
    if not gate:
        return {}
    review = _severity_rank(review_min)
    if not review or review > gate:
        review = 1
    out = {}
    for sev in ADMISSION_SEVERITY_ORDER:
        rank = _severity_rank(sev)
        if rank >= gate:
            out[sev] = _SHORTHANDS["quarantine"]
        else:
            out[sev] = _SHORTHANDS["warn"] if rank >= review else _SHORTHANDS["allow"]
    return out


def _data_json_action(raw: Any) -> tuple[SeverityAction, bool] | None:
    """A 1.0 data.json action (runtime block|allow) as a SeverityAction."""
    if not isinstance(raw, dict):
        return None
    return (
        SeverityAction(
            file=str(raw.get("file") or "none"),
            runtime="disable" if str(raw.get("runtime") or "") in ("block", "disable") else "enable",
            install=str(raw.get("install") or "none"),
        ),
        False,
    )


def _read_policy_data(policy_dir: str) -> dict[str, Any] | None:
    """Read the Secure Client policy data for legacy status output."""
    for candidate in (
        os.path.join(policy_dir, "rego", "data.json"),
        os.path.join(policy_dir, "data.json"),
    ) if policy_dir else ():
        try:
            with open(candidate, encoding="utf-8") as handle:
                data = json.load(handle)
        except (OSError, json.JSONDecodeError):
            continue
        if isinstance(data, dict):
            return data
    return None


def _secure_client_admission(policy_dir: str, target_type: str) -> CompiledAdmission:
    """The Secure Client admission, unchanged from 1.0 (Go
    ``policy.secureClientAdmission``): the actions, per-type scanner
    overrides, first-party list and scan flags of
    ``<policy_dir>/rego/data.json`` (or ``<policy_dir>/data.json``) over the
    shipped defaults, with no scanner-gate derivation, so a finding below
    the block level is a warning."""
    import json

    out = _builtin_admission(target_type)
    data: dict[str, Any] = {}
    if str(policy_dir or "").strip():
        for path in (os.path.join(policy_dir, "rego", "data.json"), os.path.join(policy_dir, "data.json")):
            try:
                with open(path, encoding="utf-8") as handle:
                    raw = handle.read()
            except OSError:
                continue
            try:
                loaded = json.loads(raw)
            except ValueError:
                loaded = {}
            data = loaded if isinstance(loaded, dict) else {}
            break
    flags = data.get("config") if isinstance(data.get("config"), dict) else {}
    scan_on_install = (
        flags["scan_on_install"]
        if isinstance(flags.get("scan_on_install"), bool)
        else out.scan_on_install
    )
    bypass = (
        flags["allow_list_bypass_scan"]
        if isinstance(flags.get("allow_list_bypass_scan"), bool)
        else out.allow_list_bypass_scan
    )
    actions, source = dict(out.actions), out.source
    raw_actions = data.get("actions")
    if isinstance(raw_actions, dict) and raw_actions:
        by_type = data.get("scanner_overrides")
        overrides = by_type.get(target_type) if isinstance(by_type, dict) else None
        for layer in (raw_actions, overrides if isinstance(overrides, dict) else {}):
            for sev, value in layer.items():
                action = _data_json_action(value)
                if action is not None:
                    actions[str(sev).upper()] = action
        source = "data.json"
    first_party = dict(out.first_party_allow)
    entries = data.get("first_party_allow_list")
    if isinstance(entries, list):
        first_party = {
            str(entry.get("target_name", "")): list(entry.get("source_path_contains") or [])
            for entry in entries
            if isinstance(entry, dict) and entry.get("target_type") == target_type
        }
    return CompiledAdmission(
        scan_on_install=scan_on_install,
        allow_list_bypass_scan=bypass,
        actions=actions,
        first_party_allow=first_party,
        source=source,
    )


def _legacy_strict_mcp(adm: Any) -> bool:
    """Keep the MCP actions a v8 -> v9 strict preset inherited and left unset."""
    defaults = getattr(adm, "defaults", None)
    if getattr(defaults, "allow_list_bypass_scan", None) is not False or getattr(defaults, "actions", None):
        return False
    skill = _compile_action_map(getattr(getattr(adm, "skill", None), "actions", None))
    return (skill.get("HIGH") == (_QUARANTINE, False)
            and skill.get("MEDIUM") == (_QUARANTINE, False)
            and skill.get("LOW") == (_WARN, False))


def _legacy_balanced_default_mcp(adm: Any) -> bool:
    """Recognize only the MCP actions the pre-1.0.4 default preset stored."""
    defaults = getattr(adm, "defaults", None)
    if (getattr(defaults, "scan_on_install", None) is not True
            or getattr(defaults, "allow_list_bypass_scan", None) is not True):
        return False
    defaults_actions = _compile_action_map(getattr(defaults, "actions", None))
    if defaults_actions != {
        "CRITICAL": (_QUARANTINE, False), "HIGH": (_QUARANTINE, False),
        "MEDIUM": (_WARN, False), "LOW": (_WARN, False), "INFO": (_WARN, False),
    }:
        return False
    mcp = _compile_action_map(getattr(getattr(adm, "mcp", None), "actions", None))
    return mcp == {
        "MEDIUM": (_QUARANTINE, False),
        "LOW": (SeverityAction(file="none", runtime="disable", install="none"), False),
    }


#: The keys :func:`_legacy_balanced_default_mcp` (and Go
#: legacyBalancedDefaultMCP) read.
_LEGACY_DEFAULT_MCP_INPUTS = (
    ("admission", "defaults", "scan_on_install"),
    ("admission", "defaults", "allow_list_bypass_scan"),
    ("admission", "defaults", "actions"),
    ("admission", "mcp", "actions"),
)


def _write_touches(path: tuple, key: tuple) -> bool:
    """Whether a write at *path* sets or unsets *key* (one is a prefix of the other)."""
    n = min(len(path), len(key))
    return tuple(path[:n]) == tuple(key[:n])


def _rule_inputs(document: Any) -> dict[tuple, Any]:
    """The values :func:`_legacy_balanced_default_mcp` reads, by key: the
    two flags and each defaults and MCP severity, as compiled."""
    from defenseclaw.config import _merge_admission

    adm = _merge_admission(document.get("admission") if isinstance(document, dict) else None)
    out: dict[tuple, Any] = {
        ("admission", "defaults", "scan_on_install"): adm.defaults.scan_on_install,
        ("admission", "defaults", "allow_list_bypass_scan"): adm.defaults.allow_list_bypass_scan,
    }
    for name, holder in (("defaults", adm.defaults), ("mcp", adm.mcp)):
        for sev, action in _compile_action_map(holder.actions).items():
            out[("admission", name, "actions", sev.lower())] = action
    return out


def legacy_default_mcp_pins(before: Any, after: Any, paths: list[tuple]) -> dict[tuple, Any]:
    """The ``admission.mcp.actions`` a config write adds so the pre-1.0.4
    default MCP compatibility covers only an untouched preset (GAP-1488).

    *before* and *after* are config.yaml, parsed, before and after a write
    that decided the key *paths*. A key the compatibility rule reads whose
    value the write changed is decided too, whoever wrote it. When *before*
    is the old default preset and the write decides such a key, each MCP
    HIGH, MEDIUM and LOW the write did not decide keeps its translated
    ``warn`` as an explicit ``admission.mcp.actions.<severity>``. One it
    decided (its own MCP key, or the defaults key MCP inherits it from)
    compiles as written, in Go and in Python, never as warn. A write that
    leaves the old preset's shape, from that preset or from any other block,
    gets its inherited MCP HIGH written under MCP, so what it wrote compiles
    as written too. Empty when the write needs nothing."""
    from defenseclaw.config import _merge_admission

    def legacy(document: Any) -> bool:
        return isinstance(document, dict) and _legacy_balanced_default_mcp(_merge_admission(document.get("admission")))

    old, new = _rule_inputs(before), _rule_inputs(after)
    paths = [tuple(path) for path in paths] + [key for key in {**old, **new} if old.get(key) != new.get(key)]
    if not any(_write_touches(path, key) for path in paths for key in _LEGACY_DEFAULT_MCP_INPUTS):
        return {}
    pins: dict[tuple, Any] = {}
    if legacy(before):
        written = {str(sev).lower() for sev in before["admission"]["mcp"]["actions"]}
        for severity in ("high", "medium", "low"):
            own = ("admission", "mcp", "actions", severity)
            inherited = ("admission", "defaults", "actions", severity)
            decided = any(_write_touches(path, own) for path in paths) or (
                severity not in written and any(_write_touches(path, inherited) for path in paths)
            )
            if not decided:
                pins[own] = "warn"
    if not pins and legacy(after):
        # The write decided all three with the preset's own values, or it
        # turned another block into the preset's shape. Either way that is
        # what was chosen: name the HIGH that MCP inherits under MCP, so
        # both compilers compile what was written.
        defaults = after["admission"]["defaults"]["actions"]
        pins[("admission", "mcp", "actions", "high")] = _inherited_high(defaults)
    return pins


def _inherited_high(defaults_actions: Any) -> Any:
    """The ``admission.defaults.actions`` HIGH entry, whatever its key case."""
    return next(value for sev, value in defaults_actions.items() if str(sev).lower() == "high")


def pin_explicit_legacy_shape(adm: Any) -> None:
    """Make an admission block chosen now compile as written (GAP-1488).

    Only a 1.0.0-1.0.3 config can hold the pre-1.0.4 default preset's
    shape without having chosen it in this release, so both compilers read
    that shape as the untouched upgraded preset. A block a 1.0.4 command
    chooses with that shape (``policy activate`` of a named policy with the
    old default actions) gets the HIGH that MCP inherits from
    ``admission.defaults`` written under ``admission.mcp.actions`` too. That
    changes no action, and the block is no longer the preset's shape."""
    if _legacy_balanced_default_mcp(adm):
        adm.mcp.actions["high"] = _inherited_high(adm.defaults.actions)


def compile_admission(cfg: Any, target_type: str) -> CompiledAdmission:
    """Compile ``admission:`` for one asset type, as the gateway does (Go
    ``policy.CompileAdmission``). Each field and severity resolves, first
    match wins: ``admission.<type>`` > (skill) the scanner gate >
    ``admission.defaults`` > the built-in default. A Secure Client host
    keeps the 1.0 admission (``_secure_client_admission``)."""
    from defenseclaw.enforce import asset_lists

    if asset_lists.is_secure_client(cfg):
        return _secure_client_admission(str(getattr(cfg, "policy_dir", "") or ""), target_type)
    adm = getattr(cfg, "admission", None)
    out = _builtin_admission(target_type)
    if target_type == "mcp" and not _legacy_strict_mcp(adm):
        # Balanced MCP scans keep findings visible without refusing ordinary
        # tools. Secure Client keeps its separate 1.0 action map above.
        out.actions.update({sev: (_WARN, False) for sev in ("HIGH", "MEDIUM", "LOW")})
    if adm is None:
        return out
    defaults = getattr(adm, "defaults", None)
    own = getattr(adm, target_type, None)

    layers = ((target_type, own), ("defaults", defaults))
    sources: dict[str, str] = {}

    def first_bool(name: str, fallback: bool) -> bool:
        sources[name] = "builtin"
        for label, layer in layers:
            value = getattr(layer, name, None) if layer is not None else None
            if value is not None:
                sources[name] = f"config:admission.{label}.{name}"
                return bool(value)
        return fallback

    scan_on_install = first_bool("scan_on_install", out.scan_on_install)
    bypass = first_bool("allow_list_bypass_scan", out.allow_list_bypass_scan)

    own_actions = _compile_action_map(getattr(own, "actions", None))
    default_actions = _compile_action_map(getattr(defaults, "actions", None))
    derived: dict[str, tuple[SeverityAction, bool]] = {}
    if target_type == "skill":
        ss = getattr(getattr(cfg, "scanners", None), "skill_scanner", None)
        derived = _derived_scanner_gate(getattr(ss, "fail_on_severity", ""), getattr(ss, "review_queue_min", ""))
    actions = dict(out.actions)
    used = set()
    for sev in ADMISSION_SEVERITY_ORDER:
        for tag, layer in (("own", own_actions), ("derived", derived), ("defaults", default_actions)):
            if sev in layer:
                actions[sev] = layer[sev]
                used.add(tag)
                break
    source = out.source
    if "own" in used:
        source = f"config:admission.{target_type}.actions"
    elif "derived" in used:
        source = "derived:scanners.skill_scanner"
    elif "defaults" in used:
        source = "config:admission.defaults.actions"

    if target_type == "mcp" and _legacy_balanced_default_mcp(adm):
        # The selected shipped preset changed in 1.0.4. Preserve explicit
        # actions and translate only its old stored action shape.
        actions.update({sev: (_WARN, False) for sev in ("HIGH", "MEDIUM", "LOW")})
        source = "compat:pre-1.0.4 default"

    sources["actions"] = source
    overrides: dict[str, dict[str, tuple[SeverityAction, bool]]] = {}
    sources["scanner_overrides"] = "builtin"
    for label, layer in reversed(layers):
        for scanner, raw in (getattr(layer, "scanner_overrides", None) or {}).items() if layer is not None else ():
            compiled = _compile_action_map(raw)
            if compiled:
                overrides.setdefault(str(scanner).strip(), {}).update(compiled)
                sources["scanner_overrides"] = f"config:admission.{label}.scanner_overrides"

    first_party = dict(out.first_party_allow)
    first_party_entries: dict[str, list[AdmissionFirstParty]] = {}
    sources["first_party_allow_list"] = "builtin"
    for label, layer in layers:
        entries = getattr(layer, "first_party_allow_list", None) if layer is not None else None
        # An explicit empty list allows nothing first party (Go firstParty
        # treats a non-nil empty list the same way); None inherits.
        if entries is not None:
            # Entries that share a name all apply (Go and Rego match any of
            # them), so their markers are merged, not replaced.
            first_party = {}
            for entry in entries:
                name = str(getattr(entry, "name", ""))
                entry_markers = list(getattr(entry, "source_path_contains", []) or [])
                markers = first_party.setdefault(name, [])
                markers.extend(marker for marker in entry_markers if marker not in markers)
                first_party_entries.setdefault(name, []).append(AdmissionFirstParty(
                    name=name, source_path_contains=entry_markers, reason=getattr(entry, "reason", ""),
                ))
            sources["first_party_allow_list"] = f"config:admission.{label}.first_party_allow_list"
            break
    return CompiledAdmission(
        scan_on_install=scan_on_install,
        allow_list_bypass_scan=bypass,
        actions=actions,
        scanner_overrides=overrides,
        first_party_allow=first_party,
        first_party_entries=first_party_entries,
        source=source,
        field_sources=sources,
    )


def evaluate_admission(
    pe: Any,
    *,
    target_type: str,
    name: str,
    source_path: str = "",
    connector: str = "",
    url: str = "",
    command: str = "",
    args: list[str] | None = None,
    transport: str = "",
    runtime_surface: str = "cli",
    config: Any | None = None,
    asset_policy: Any | None = None,
    scan_result: Any | None = None,
    action_entry: Any | None = None,
    include_quarantine: bool = False,
    allow_first_party: bool = True,
    content_path: str = "",
) -> AdmissionDecision:
    """Evaluate admission for a target from config.yaml.

    ``content_path`` is where the asset's bytes are when they are not yet
    at ``source_path`` (an install decides its staged copy before it is
    swapped in); path rules always use ``source_path``.

    ``config`` defaults to ``pe.cfg``; ``asset_policy`` to its
    ``asset_policy``. Operator block entries always win. Operator allow
    entries skip scanning after asset policy has enforced admin
    deny/default-deny controls. First-party entries are subject to
    ``allow_list_bypass_scan``.
    """
    if config is None:
        config = getattr(pe, "cfg", None)
    if asset_policy is None:
        asset_policy = getattr(config, "asset_policy", None)
    legacy = getattr(pe, "_legacy_rows", lambda: False)()

    blocked_reason = _action_reason(action_entry, default=f"{target_type} '{name}' is on the block list")
    if hasattr(pe, "is_blocked_for_connector"):
        blocked = pe.is_blocked_for_connector(
            target_type, name, connector, source_path=source_path, url=url,
            command=command, args=args or [], transport=transport,
        )
    else:
        blocked = pe.is_blocked(target_type, name)
    if blocked:
        return AdmissionDecision("blocked", blocked_reason, source="manual-block")

    asset_decision = evaluate_asset_policy(
        asset_policy,
        target_type=target_type,
        name=name,
        connector=connector,
        source_path=source_path,
        url=url,
        command=command,
        args=args or [],
        transport=transport,
        runtime_surface=runtime_surface,
        secure_client=legacy,
    )
    if asset_decision.verdict == "blocked":
        return asset_decision

    def _done(decision: AdmissionDecision) -> AdmissionDecision:
        # GAP-2390: keep an observe-mode would-block, and the warning of an
        # empty required registry under registry_empty_action warn, on
        # whatever decision the rest of admission reaches, so install paths
        # can warn and audit it.
        if not asset_decision.source.endswith(("-observe", "-empty-warn")):
            return decision
        return replace(
            decision,
            observed_reason=asset_decision.reason,
            observed_source=asset_decision.source,
        )

    allowed_reason = _action_reason(action_entry, default=f"{target_type} '{name}' is on the allow list — scan skipped")
    if legacy:
        legacy_decision = _legacy_allow_decision(pe, target_type, name, connector, source_path, allowed_reason)
        if legacy_decision is not None:
            return _done(legacy_decision)
    elif asset_decision.source == "asset-policy-allow":
        # The allow matched with the presented source path, so an allow
        # pinned to one on-disk asset never transfers to another that only
        # shares the name (F-0941, F-0401).
        return _done(AdmissionDecision("allowed", allowed_reason, source="manual-allow"))

    quarantined = (
        pe.is_quarantined_for_connector(target_type, name, connector)
        if connector
        else pe.is_quarantined(target_type, name)
    )
    if include_quarantine and quarantined:
        reason = _action_reason(action_entry, default="quarantined")
        return _done(AdmissionDecision("rejected", f"quarantined: {reason}", source="quarantine"))

    policy = compile_admission(config, target_type)

    # F-0742: callers evaluating untrusted-provenance inventory rows (e.g. a
    # ``source: user`` AIBOM entry) pass ``allow_first_party=False`` so the
    # first-party allow list cannot bless an operator/third-party asset that
    # merely lands under a first-party provenance directory.
    fp_constraints = policy.first_party_allow.get(name)
    if allow_first_party and fp_constraints is not None and policy.allow_list_bypass_scan:
        from defenseclaw.enforce.asset_lists import path_has_components

        configured = policy.field_sources.get("first_party_allow_list", "").startswith("config:")
        # GAP-1212: the shipped CodeGuard skill is trusted by its content in
        # every connector's skills folder, not only the folders the entry names.
        verify_by_content = not legacy and _content_verified_first_party(target_type, name)
        matched_entry = None
        if configured:
            matched_entry = next((
                entry for entry in policy.first_party_entries[name]
                if verify_by_content or any(
                    path_has_components(source_path, marker) for marker in entry.source_path_contains
                )
            ), None)
            path_matches = matched_entry is not None
        else:
            path_matches = verify_by_content or _matches_provenance(fp_constraints, source_path)
        if path_matches and (legacy or _own_first_party_content(target_type, name, content_path or source_path)):
            default_reason = f"{target_type} '{name}' is trusted first-party content (first_party_allow_list)"
            reason = default_reason if legacy else _action_reason(matched_entry, default=default_reason)
            return _done(AdmissionDecision("allowed", reason, source="policy-allow"))

    if scan_result is None:
        if not policy.scan_on_install:
            return _done(AdmissionDecision(
                "allowed",
                "scan_on_install disabled — allowed without scan",
                source="scan-disabled",
            ))
        return _done(AdmissionDecision("scan", "scan required", source="scan-required"))

    finding_count, severity = _scan_summary(scan_result)
    judge_only = _judge_only_plugin_high(config, policy, target_type, connector, scan_result, severity)
    if judge_only:
        policy = replace(policy, actions={**policy.actions, "HIGH": (_WARN, False)})
    action, allow = effective_action_for(policy, severity=severity, scanner=_scanner_name(scan_result))

    if finding_count <= 0:
        return _done(AdmissionDecision("clean", "scan clean", action=_WARN, source="scan-clean"))

    detail = f"{finding_count} {'finding' if finding_count == 1 else 'findings'}, max {severity}"
    if action_blocks(action):
        return _done(AdmissionDecision("rejected", detail, action=action, source="scan-rejected"))
    if allow:
        return _done(AdmissionDecision("allowed", detail, action=action, source="scan-allowed"))
    source = "scan-judge-warning" if judge_only else "scan-warning"
    return _done(AdmissionDecision("warning", detail, action=action, source=source))


def _meta_judge_missed_threat(rule: str) -> bool:
    """A meta-judge missed threat (META-LLM-<N>), Go ``metaJudgeMissedThreat``.

    GAP-2107: the number is the model's own count, so every missed threat
    counts, not only META-LLM-001. The ids the scanner writes do not.
    """
    return rule.startswith("META-LLM-") and rule not in ("META-LLM-CORR", "META-LLM-FP-ADVISORY", "META-LLM-UNKNOWN")


def _judge_only_plugin_high(cfg: Any, policy: CompiledAdmission, target_type: str, connector: str,
                            scan_result: Any, severity: str) -> bool:
    """The GAP-1389 pre-step: Go ``policy.WarnJudgeOnlyPluginHigh``, same rules."""
    from defenseclaw.enforce import asset_lists

    adm, findings = getattr(cfg, "admission", None), getattr(scan_result, "findings", None)
    tier = getattr(getattr(cfg, "guardrail", None), "hook_policy_tier", None)
    medium, _ = effective_action_for(policy, severity="MEDIUM", scanner=_scanner_name(scan_result))
    if (target_type != "plugin" or cfg is None or asset_lists.is_secure_client(cfg) or severity.upper() != "HIGH"
            or not isinstance(findings, list) or _legacy_strict_mcp(adm) or not callable(tier)
            or "HIGH" in policy.scanner_overrides.get(_scanner_name(scan_result), {})
            or any("HIGH" in _compile_action_map(getattr(getattr(adm, k, None), "actions", None))
                   for k in ("plugin", "defaults"))
            or medium.install == "block" or medium.runtime == "disable" or medium.file == "quarantine"):
        return False
    judge_high = False
    for f in findings:
        rank, rule = _severity_rank(str(getattr(f, "severity", ""))), str(getattr(f, "rule_id", "") or "")
        judge = (rule.startswith("LLM-") and rule != "LLM-SCAN-ERROR") or rule.startswith("META-LLM-")
        if rank == 4 and (rule.startswith("LLM-OB-") or _meta_judge_missed_threat(rule)):
            judge_high = True
        elif rank == 0 or rank >= 4 or (rank == 3 and not judge and rule != "SCAN-LLM-NO-SOURCE"):
            return False
    return judge_high and tier(connector) != "strict"


def _legacy_allow_decision(
    pe: Any, target_type: str, name: str, connector: str, source_path: str, allowed_reason: str,
) -> AdmissionDecision | None:
    """The Secure Client allow read from the actions table, unchanged."""
    if not (
        pe.is_allowed_for_connector(target_type, name, connector)
        if connector
        else pe.is_allowed(target_type, name)
    ):
        return None
    # An allow registered with a source_path must not auto-allow a different
    # on-disk asset that shares the name; an empty presented path cannot
    # prove it is the pinned asset either (F-0401).
    existing = _effective_action_entry(pe, target_type, name, connector)
    existing_path = getattr(existing, "source_path", None) if existing else None
    if existing_path and existing_path != source_path:
        presented = source_path or "(no source path presented)"
        return AdmissionDecision(
            "rejected",
            (
                f"allow entry for {target_type} '{name}' is pinned to "
                f"{existing_path!r}, but the presented asset is at "
                f"{presented!r} — failing closed"
            ),
            source="manual-allow-path-mismatch",
        )
    return AdmissionDecision("allowed", allowed_reason, source="manual-allow")


def _scanner_name(scan_result: Any) -> str:
    if isinstance(scan_result, dict):
        return str(scan_result.get("scanner_name") or scan_result.get("scanner") or "")
    return str(getattr(scan_result, "scanner", "") or "")


def evaluate_asset_policy(
    asset_policy: Any | None,
    *,
    target_type: str,
    name: str,
    connector: str = "",
    source_path: str = "",
    url: str = "",
    command: str = "",
    args: list[str] | None = None,
    transport: str = "",
    runtime_surface: str = "cli",
    secure_client: bool = False,
) -> AdmissionDecision:
    # Version 9 operator lists enforce in every mode. Secure Client keeps
    # the v8 enabled/mode behavior for these asset-policy rules.
    from defenseclaw.enforce import asset_lists

    if secure_client and not getattr(asset_policy, "enabled", False):
        return AdmissionDecision("allowed", "asset policy disabled", source="asset-policy-disabled")

    verdict, rule = asset_lists.list_decision(
        asset_policy, target_type, name, connector,
        source_path=source_path, url=url, command=command, args=args or [], transport=transport,
    )
    if verdict == asset_lists.LIST_DENY:
        reason = getattr(rule, "reason", "") or f"{target_type} {name!r} is denied by asset policy"
        if secure_client:
            mode_resolver = getattr(asset_policy, "effective_mode", None)
            mode = mode_resolver(connector) if callable(mode_resolver) else getattr(asset_policy, "mode", "observe")
            return _asset_policy_block_or_observe(mode, reason, "asset-policy-deny")
        return AdmissionDecision("blocked", reason, source="asset-policy-deny")
    if verdict == asset_lists.LIST_ALLOW:
        reason = getattr(rule, "reason", "") or f"{target_type} {name!r} is explicitly allowed"
        return AdmissionDecision("allowed", reason, source="asset-policy-allow")

    if not getattr(asset_policy, "enabled", False):
        return AdmissionDecision("allowed", "asset policy disabled", source="asset-policy-disabled")

    # Per-connector resolution (OTHER-7): prefer the AssetPolicyConfig
    # resolvers so a connector with an override gets its own scalar settings
    # (default / registry_required / registry_empty_action) and mode. Stay
    # duck-typed — callers/tests that pass a bare object without the resolvers
    # fall back to the global per-type policy and global mode, which is the
    # legacy behavior and also exactly what the resolvers return when no
    # per-connector override is configured.
    type_resolver = getattr(asset_policy, "effective_asset_type_policy", None)
    if callable(type_resolver):
        policy = type_resolver(connector, target_type)
    else:
        policy = getattr(asset_policy, target_type, None)
    if policy is None:
        return AdmissionDecision("allowed", "asset policy unsupported target", source="asset-policy-unsupported")

    mode_resolver = getattr(asset_policy, "effective_mode", None)
    if callable(mode_resolver):
        mode = mode_resolver(connector)
    else:
        mode = getattr(asset_policy, "mode", "observe")

    rule_args = args or []
    registry = getattr(policy, "registry", [])
    # F-1906: registry membership for MCP servers is the gate that lets a
    # command actually run, so it must be matched strictly. The loose match
    # (command BASENAME + argv PREFIX) let an attacker register a benign basename
    # like ``npx`` and then run ``/tmp/evil/npx`` with extra trailing argv while
    # still "matching" the registry rule. Compare the full command and require an
    # exact argv match for the MCP registry. Denied/allowed rules keep the looser
    # semantics so an over-broad *block* still fires.
    registered = _find_asset_rule(
        registry,
        name,
        connector,
        source_path,
        url,
        command,
        rule_args,
        transport,
        strict=(target_type == "mcp"),
    ) is not None
    if registry and registered:
        return AdmissionDecision("allowed", f"{target_type} {name!r} is registered", source="asset-policy-registry")

    if getattr(policy, "registry_required", False):
        # Split "registry configured but unmatched" from "registry empty",
        # mirroring the Go gateway (internal/config/asset_policy.go
        # EvaluateAssetPolicy): a *configured* (non-empty) registry that does
        # not list this asset is always a hard "not approved" block.
        if registry:
            return _asset_policy_block_or_observe(
                mode,
                f"{target_type} {name!r} is not in the approved registry",
                "asset-policy-registry-required",
            )
        # Registry required but empty → governed by registry_empty_action.
        # Only "deny" blocks. "warn" lets the asset through to the default
        # check but says why (p0 GAP-0941), as the Go gateway does; "allow"
        # falls through silently (see _normalize_registry_empty_action).
        empty_action = _normalize_registry_empty_action(
            getattr(policy, "registry_empty_action", "deny")
        )
        if empty_action == "deny":
            return _asset_policy_block_or_observe(
                mode,
                f"{target_type} {name!r} is blocked because asset policy "
                f"requires a registry but none is configured",
                "asset-policy-registry-required-empty",
            )
        if empty_action == "warn" and str(getattr(policy, "default", "allow")).strip().lower() not in {"deny", "block"}:
            return AdmissionDecision(
                "allowed",
                f"{target_type} {name!r} is allowed with a warning: asset policy "
                f"requires a registry but none is configured (registry_empty_action: warn)",
                source="asset-policy-registry-required-empty-warn",
            )

    if str(getattr(policy, "default", "allow")).strip().lower() in {"deny", "block"}:
        return _asset_policy_block_or_observe(
            mode,
            f"{target_type} {name!r} is denied by default asset policy",
            "asset-policy-default-deny",
        )

    return AdmissionDecision(
        "allowed",
        f"{target_type} {name!r} allowed by default asset policy",
        source="asset-policy-default-allow",
    )


def _asset_policy_block_or_observe(mode: Any, reason: str, source: str) -> AdmissionDecision:
    """Block in action mode, observe (allow + ``-observe`` source) otherwise.

    ``mode`` is the already-resolved effective mode for the connector (see
    OTHER-7 per-connector resolution in :func:`evaluate_asset_policy`), not
    the AssetPolicyConfig object — so a connector overriding ``mode: action``
    blocks while one inheriting ``observe`` only flags would-block.
    """
    if str(mode).strip().lower() == "action":
        return AdmissionDecision("blocked", reason, source=source)
    return AdmissionDecision("allowed", reason, source=source + "-observe")


def _normalize_registry_empty_action(value: Any) -> str:
    """Canonicalize registry_empty_action for an empty-but-required registry.

    Returns one of ``"deny"`` / ``"warn"`` / ``"allow"`` (the three values
    documented on ``config.AssetTypePolicy.registry_empty_action``). Only
    ``"deny"`` blocks; ``"warn"`` and ``"allow"`` fall through to the
    default check, ``"warn"`` with a decision that names the empty registry.
    ``"deny"``/``"block"``/``""`` and any unrecognised value stay fail-closed
    as ``"deny"``. The Go gateway's ``normalizeRegistryEmptyAction``
    (internal/config/asset_policy.go) resolves the same three values.
    """
    v = str(value).strip().lower()
    if v == "allow":
        return "allow"
    if v == "warn":
        return "warn"
    return "deny"


def _find_asset_rule(
    rules: list[Any],
    name: str,
    connector: str,
    source_path: str,
    url: str,
    command: str,
    args: list[str],
    transport: str,
    *,
    strict: bool = False,
    connector_scope: str | None = None,
) -> Any | None:
    for rule in rules:
        rule_connector = str(getattr(rule, "connector", "") or "").strip()
        if connector_scope == "scoped":
            if not rule_connector:
                continue
            if connector_paths.normalize(rule_connector) != connector_paths.normalize(connector):
                continue
        elif connector_scope == "global" and rule_connector:
            continue
        if _asset_rule_matches(
            rule, name, connector, source_path, url, command, args, transport, strict=strict
        ):
            return rule
    return None


def _effective_action_entry(
    pe: Any,
    target_type: str,
    name: str,
    connector: str = "",
) -> Any | None:
    if not hasattr(pe, "get_action"):
        return None
    if connector:
        try:
            scoped = pe.get_action(target_type, name, connector)
        except TypeError:
            scoped = None
        if scoped is not None and getattr(getattr(scoped, "actions", None), "install", ""):
            return scoped
    return pe.get_action(target_type, name)


_HTTP_TRANSPORT_NAMES = frozenset({"http", "streamable-http", "streamable_http", "streamablehttp"})


def _canonical_mcp_transport(transport: Any, url: str = "", command: str = "") -> str:
    """Fold the names of one MCP transport together (GAP-2122).

    ``http`` and ``streamable-http`` are the same HTTP transport for a URL
    server, so a registry rule pinned to either admits the other. An empty
    transport takes the one the server's shape implies (``http`` for a URL,
    ``stdio`` for a command), as ``mcp set --url`` without ``--transport``
    does. ``sse`` and the other transports stay distinct. Mirrors the Go
    ``canonicalMCPTransport``.
    """
    value = str(transport or "").strip().lower()
    if value in _HTTP_TRANSPORT_NAMES:
        return "http"
    if not value:
        if str(url or "").strip():
            return "http"
        if str(command or "").strip():
            return "stdio"
    return value


def asset_name_key(name: Any) -> str:
    """The form asset_policy compares skill, MCP and plugin names in: trimmed,
    Unicode NFC and case-folded the way Go ``config.SameAssetName``
    (``strings.EqualFold``) folds. A rule written in the composed spelling of
    a name like "café" matches the decomposed spelling another tool wrote
    (GAP-0432), and final sigma, capital sigma and sigma are one letter on
    both sides (p0 GAP-1305). The folding is Go's own table
    (_asset_name_fold.py), not ``str.casefold``/``str.lower``, which fold
    differently and follow the interpreter's Unicode version."""
    fold = _name_fold()
    return "".join(fold.get(ch, ch) for ch in unicodedata.normalize("NFC", str(name or "").strip()))


@functools.cache
def _name_fold() -> dict[str, str]:
    fold: dict[str, str] = {}
    for run in FOLD_RUNS.split():
        start, count, stride, delta = run.split(":")
        first, step, shift = int(start, 16), int(stride), int(delta)
        for i in range(int(count)):
            code = first + i * step
            fold[chr(code)] = chr(code + shift)
    return fold


def _asset_rule_matches(
    rule: Any,
    name: str,
    connector: str,
    source_path: str,
    url: str,
    command: str,
    args: list[str],
    transport: str,
    *,
    strict: bool = False,
) -> bool:
    constrained = False
    if getattr(rule, "name", ""):
        constrained = True
        if asset_name_key(rule.name) != asset_name_key(name):
            return False
    if getattr(rule, "connector", ""):
        constrained = True
        # Compare connector-name-insensitively (case + hyphen/underscore
        # aliases) so an asset rule keyed on a documented alias such as
        # "claude-code" still matches the registry-canonical active connector
        # "claudecode". A literal lower-case compare silently failed to fire
        # the rule, letting a server through that policy meant to block.
        if connector_paths.normalize(str(rule.connector)) != connector_paths.normalize(connector):
            return False
    if getattr(rule, "url", ""):
        constrained = True
        if str(rule.url).strip() != url.strip():
            return False
    if getattr(rule, "command", ""):
        constrained = True
        # F-1906: a basename-only compare lets ``/tmp/evil/npx`` satisfy a rule
        # pinned to ``npx``. Under strict matching (MCP registry membership) the
        # FULL command string must match so a substituted absolute path cannot
        # impersonate a registered binary. Denied/allowed rules stay basename-
        # based so an operator can broadly block by binary name.
        if strict:
            if str(rule.command).strip() != command.strip():
                return False
        elif os.path.basename(str(rule.command).strip()) != os.path.basename(command.strip()):
            return False
    prefix = getattr(rule, "args_prefix", []) or []
    if prefix:
        constrained = True
        # F-1906: an argv *prefix* match lets an attacker append trailing args
        # (e.g. a second server spec or ``--allow-everything``) while still
        # matching a registry rule. Under strict matching require an EXACT argv
        # match — no extra trailing arguments — so the registered command line
        # is the only one admitted.
        if strict:
            if len(args) != len(prefix):
                return False
        elif len(args) < len(prefix):
            return False
        for idx, want in enumerate(prefix):
            if str(want).strip() != str(args[idx]).strip():
                return False
    elif strict and args:
        # A strict registry rule that pins a command but specifies no argv must
        # only admit the bare command — reject any presented arguments rather
        # than ignoring them (which would let trailing argv slip through).
        if getattr(rule, "command", ""):
            constrained = True
            return False
    if getattr(rule, "transport", ""):
        constrained = True
        if _canonical_mcp_transport(rule.transport) != _canonical_mcp_transport(transport, url, command):
            return False
    needles = getattr(rule, "source_path_contains", []) or []
    if needles:
        constrained = True
        normalized = source_path.replace("\\", "/").lower()
        if not any(str(needle).replace("\\", "/").lower() in normalized for needle in needles):
            return False
    return constrained


def effective_action_for(
    policy: CompiledAdmission,
    *,
    severity: str,
    scanner: str = "",
) -> tuple[SeverityAction, bool]:
    """The scanner override, then the severity action, then fail closed
    (admission.rego ``_effective_action``)."""
    sev = severity.upper()
    override = policy.scanner_overrides.get(scanner, {})
    if sev in override:
        return override[sev]
    if sev in policy.actions:
        return policy.actions[sev]
    return _FAIL_CLOSED


def _scan_summary(scan_result: Any) -> tuple[int, str]:
    if hasattr(scan_result, "findings") and hasattr(scan_result, "max_severity"):
        findings = getattr(scan_result, "findings", []) or []
        return len(findings), str(scan_result.max_severity())

    if isinstance(scan_result, dict):
        count = scan_result.get("total_findings")
        if count is None:
            count = scan_result.get("finding_count", 0)
        severity = scan_result.get("max_severity", "INFO")
        return int(count or 0), str(severity)

    return 0, "INFO"


# F-0141: a first-party provenance marker is only trustworthy when it lives
# under a DefenseClaw/agent-framework *home* the attacker cannot create siblings
# in without already owning that home. These are the leaf directory names of the
# per-connector or shared agent-framework homes. A marker run must be anchored
# to one of these (either the marker begins with a home, or the component
# immediately preceding the matched run is a home) so a user-writable parent
# that merely *contains* the component subsequence — e.g.
# ``/tmp/attacker/extensions/defenseclaw`` — does NOT bless the asset.
_DEFENSECLAW_HOME_COMPONENTS = frozenset(
    {
        ".defenseclaw",
        ".openclaw",
        ".zeptoclaw",
        ".claude",
        ".codex",
    }
)
_AMP_HOME_PREFIX = (".config", "amp")


def _matches_amp_user_home(
    source_path: str,
    constraint_parts: list[str],
) -> bool:
    """Match an Amp first-party marker only at the resolved user-home path."""

    if tuple(constraint_parts[: len(_AMP_HOME_PREFIX)]) != _AMP_HOME_PREFIX:
        return False
    expanded_home = os.path.expanduser("~")
    if expanded_home == "~":
        return False
    resolved_home = os.path.realpath(expanded_home)
    resolved_source = os.path.realpath(os.path.expanduser(source_path))
    expected_source = os.path.realpath(os.path.join(resolved_home, *constraint_parts))
    try:
        common_path = os.path.commonpath((resolved_home, resolved_source))
    except ValueError:
        return False
    if os.path.normcase(common_path) != os.path.normcase(resolved_home):
        return False
    return os.path.normcase(resolved_source) == os.path.normcase(expected_source)


def _content_verified_first_party(target_type: str, name: str) -> bool:
    """Whether :func:`_own_first_party_content` checks this entry by the asset's
    bytes, so its folder markers add nothing. Mirrors Go
    ``contentVerifiedFirstParty``."""
    return target_type == "skill" and name == "codeguard"


def _own_first_party_content(target_type: str, name: str, source_path: str) -> bool:
    """Whether a first-party entry may trust the asset at *source_path* (GAP-0419).

    A skills or plugins folder holds whatever the user installs, so the names
    of DefenseClaw's own assets never switch the scan off by themselves: an
    entry named ``codeguard`` trusts only an exact copy of the shipped
    CodeGuard skill, and an entry named ``defenseclaw`` trusts no plugin here
    (the gateway recognizes DefenseClaw's own plugin by its bytes). Other
    first-party entries keep their name and location match. Mirrors Go
    ``AdmissionInput.VerifyFirstParty``.
    """
    if target_type == "skill" and name == "codeguard":
        from defenseclaw.codeguard_skill import is_shipped_codeguard_skill

        return is_shipped_codeguard_skill(source_path)
    if target_type == "plugin" and name == "defenseclaw":
        return False
    return True


def _matches_provenance(constraints: list[str], source_path: str) -> bool:
    """True if no constraints exist, or if source_path is a path
    *component* match against one of them that is anchored to a
    DefenseClaw-owned home.

    The first iteration of this matcher compared each constraint with
    ``in normalised``, a substring test over the whole path string, which
    accepted attacker paths whose components incidentally embedded the
    constraint (``/tmp/user/.defenseclaw-evil/defenseclaw``). That was
    tightened to a contiguous full-*component* match, but that alone still
    accepted a user-writable parent that merely *contained* the component
    subsequence: a bare marker like ``extensions/defenseclaw`` matched
    ``/tmp/attacker/extensions/defenseclaw`` anywhere in the tree.

    F-0141 anchors the match to a DefenseClaw-owned home: the matched run
    must either start with a known home component (e.g.
    ``.openclaw/extensions/defenseclaw``) or be immediately preceded in the
    source path by one (so a marker leaf is only honored under a real home).
    A location an unprivileged principal controls — which by definition does
    not contain a DefenseClaw home as the anchoring parent — cannot match.
    """
    if not constraints:
        return True
    if not source_path:
        return False
    normalised = source_path.replace("\\", "/").lower()
    components = [c for c in normalised.split("/") if c]
    for raw in constraints:
        constraint = raw.replace("\\", "/").lower().strip("/")
        if not constraint:
            continue
        constraint_parts = [p for p in constraint.split("/") if p]
        if not constraint_parts:
            continue
        # Match constraint as a contiguous run of full path
        # components in the source path.
        clen = len(constraint_parts)
        for i in range(len(components) - clen + 1):
            if components[i : i + clen] != constraint_parts:
                continue
            # F-0141: the run must be anchored to a DefenseClaw-owned home —
            # either the constraint itself begins with one, or the component
            # directly above the matched run is one. Otherwise an attacker
            # parent (``/tmp/attacker/extensions/defenseclaw``) would match.
            if constraint_parts[0] in _DEFENSECLAW_HOME_COMPONENTS:
                return True
            # Amp's config home does not have a unique top-level component:
            # trusting the suffix ``.config/amp`` would bless the same marker
            # under an attacker path. Require its exact canonical location
            # beneath the current user's resolved home.
            if _matches_amp_user_home(source_path, constraint_parts):
                return True
            if i > 0 and components[i - 1] in _DEFENSECLAW_HOME_COMPONENTS:
                return True
    return False


def _action_reason(action_entry: Any | None, *, default: str) -> str:
    reason = getattr(action_entry, "reason", "") if action_entry is not None else ""
    return reason or default
