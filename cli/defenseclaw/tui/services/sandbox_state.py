# Copyright 2026 Cisco Systems, Inc. and its affiliates
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# SPDX-License-Identifier: Apache-2.0

"""Pure model for the Sandboxes panel.

The panel shows the daemon's OpenShell sandboxes (``/api/v1/sandbox/...``),
the live activity feed (egress allowed and blocked, tool blocks, findings) and
the rare asks. No I/O happens here: the app feeds decoded REST payloads and
activity events in, and the model answers what to render and which action a
key asked for. A failed refresh keeps the last good snapshot, because an empty
list during a daemon restart would read as "no sandboxes" rather than as a lost
connection.
"""

from __future__ import annotations

import ipaddress
import os
import re
import time
from collections import deque
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from typing import Any

from defenseclaw import sandbox_backends

# How long the panel waits before asking again after the daemon did not give it the policy.
MANAGED_EXPLAIN_RETRY_SECONDS = 30
# How long a live policy change stays on the panel as a chip.
POLICY_CHIP_SECONDS = 90
# The match kinds of a managed explain, in the user's words.
_MATCH_TEXT = {
    "agent": "your agent is assigned to it",
    "user": "you are assigned to it",
    "connector": "this agent is assigned to it",
    "default": "the default for everyone",
    "default_unverified": "the default (your identity could not be verified)",
    "default_lookup_failed": "the default (your directory couldn't be reached; no assignment needs the missing facts)",
    "none": "no profile applies; your organization's floor does",
}

SANDBOX_VIEWS: tuple[str, ...] = ("sandboxes", "activity", "asks")
VIEW_TITLES = {"sandboxes": "Sandboxes", "activity": "Activity", "asks": "Asks"}
# Keys that act on the selected row in every view (a, A and x act on the
# selected ask in the Asks view).
_SELECTION_KEYS = frozenset({"u", "U", "R", "P", "s", "d", "c"})

# The Runtime column of the Sandboxes table (shown once Agent Substrate agents are listed).
RUNTIME_OPENSHELL = "openshell"
RUNTIME_SUBSTRATE = "substrate"


# The managed daemon's temporary setup-change notice (Go
# sandboxapi.UnavailableSetupChanging): it says to retry, so the TUI adds no
# exception contact to it.
SETUP_CHANGING_NOTICE = (
    "your organization changed how sandboxes run on this computer, and DefenseClaw is still setting that up; "
    "try again in a few minutes"
)

# Go sandboxapi.OrganizationOffReason and AccountNotAllowedReason: the
# managed daemon's reason while the organization turned sandboxes off, and
# while the account's profile does not allow them.
ORGANIZATION_OFF_REASON = "sandboxes are turned off by your organization"
ACCOUNT_NOT_ALLOWED_REASON = "your organization doesn't allow sandboxes for your account"


@dataclass(frozen=True)
class ComputeDriver:
    """The OpenShell compute driver a gateway runs, as far as the panel needs it.

    A port of the table in internal/sandbox/openshell/driver.go: ``label`` is what
    the status line calls it, and a driver without ``host_mounts`` runs
    every sandbox on a copy (pull brings the work back).
    """

    name: str
    label: str
    host_mounts: bool


COMPUTE_DRIVERS: dict[str, ComputeDriver] = {
    "docker": ComputeDriver("docker", "docker", True),
    "vm": ComputeDriver("vm", "MicroVM", False),
}


def compute_driver(name: str) -> ComputeDriver:
    """The driver ``gateway.driver`` names (openshell.LookupDriver).

    Empty is docker: a daemon older than the field drove docker only. A
    driver the table does not know mounts nothing, as in Go.
    """
    name = name.strip()
    return COMPUTE_DRIVERS.get(name or "docker") or ComputeDriver(name, name, False)


# The feed keeps this many events; the daemon's own buffer is the history.
FEED_LIMIT = 500
# A destination blocked again within this window does not toast again.
TOAST_DEDUPE_SECONDS = 60.0
# The header's blocked-destination line shows blocks this recent; older ones
# stay in Activity (t).
BLOCK_BANNER_SECONDS = 15 * 60

ADMIN_MESSAGE = "blocked by your organization's DefenseClaw policy"

# A project's repository sandbox policy (packs.RepoPolicyPath).
REPO_POLICY_PATH = ".defenseclaw/sandbox.yaml"


def detached_run_text(run: Any, name: str) -> str:
    """The detail's line for the detached run whose log a stop kept, or "" (GAP-0273).

    ``run`` is ``GET .../logs`` (state, exit, started_at), which the daemon
    keeps whenever it stops the sandbox.
    """
    data = _dict(run)
    outcome = {
        "exited": f"finished: exited with status {_text(data.get('exit')) or '?'}",
        "interrupted": "did not finish: the sandbox stopped while it ran",
        "running": "was still going when the sandbox stopped",
    }.get(_text(data.get("state")), "")
    if not outcome:
        return ""
    started = _time(data.get("started_at"))
    when = f", started {started.astimezone().strftime('%H:%M')}" if started else ""
    return f"{outcome}{when} · log: defenseclaw sandbox logs {name}"


def branch_name_problem(value: str) -> str | None:
    """Why the TUI's Pull cannot use a branch name, or None; git judges the rest (GAP-0266)."""
    name = value.strip()
    if not name:
        return "Type a branch name."
    if name.startswith("-") or any(ch.isspace() for ch in name):
        return "A branch name has no spaces and does not start with -."
    return None
# The next step after an openshell.admin.allow_unblock refusal.
ADMIN_UNBLOCK_NEXT = "ask your DefenseClaw administrator (openshell.admin.allow_unblock is off)"
# A saved unblock (sandbox.egress.unblocked) the organization's policy ignores.
ADMIN_UNBLOCK_IGNORED = "your saved unblock is off: openshell.admin.allow_unblock"
# u on a tool block: DefenseClaw's rules decided it, not the egress policy.
TOOL_BLOCK_HINT = (
    "u lifts only blocked destinations (✗); DefenseClaw's guardrail rules decide tool calls "
    "(see: defenseclaw policy list)."
)
TOOL_BLOCK_DECIDED_BY = "DefenseClaw's guardrail rules, which u does not change (see: defenseclaw policy list)"
# sandboxapi.HooksUnreachableWarning.
HOOKS_UNREACHABLE_WARNING = "DefenseClaw hooks are not reaching the daemon; every tool call is being blocked"
# The Asks view with nothing waiting. An ask is an OpenShell draft rule for a
# connection that went around DefenseClaw's proxy and that triage does not
# decide on its own (triage.judgeEndpoint): a private-network address with
# every pack, a host off the allowlist with balanced, and every new
# destination with strict. A port on this machine drafts none (OpenShell
# denies the mapping itself): DefenseClaw raises the ask for a port the run
# named with --host-port (manager.hostPortAsk), and refuses every other one.
NO_ASKS_TEXT = (
    "No asks are waiting. An ask appears when a program connects around DefenseClaw's proxy: "
    "to a private-network address with any pack, to a host off the allowlist with balanced, "
    "and to every new destination with strict. A port on this machine asks only if the run named it "
    "with --host-port PORT; approve that ask to open the port."
)

# sandboxapi.reasonTexts (internal/sandbox/sandboxapi/reasons.go), word for
# word, so the panel reads like `sandbox activity` and the alerts; a test
# holds the two tables together (GAP-0155). host_local is triage's reason of
# a host-port ask, which the Go feed shows as the daemon's sentence.
REASON_LABELS: dict[str, str] = {
    "transparent_tcp_policy_denied": "no OpenShell rule allows it",
    "transparent_tcp_mapping_denied": "no OpenShell rule allows this port",
    "policy_dns_ineligible": "no OpenShell rule allows the name",
    "paste_site": "paste site",
    "file_drop": "file-sharing site",
    "webhook_catcher": "webhook catcher",
    "tunnel": "tunnel service",
    "anonymizer": "anonymizer",
    "host_internal": "this machine",
    "private_network": "private network",
    "port_not_allowed": "port not allowed",
    "invalid_destination": "invalid destination",
    "admin_block": "blocked by your organization",
    "admin_allow_only": "not on your organization's allowed list",
    "operator_block": "on your block list",
    "pack_block": "on the pack's block list",
    "repo_policy_block": "on the repository policy's block list, .defenseclaw/sandbox.yaml",
    "firewall_block": "a deny rule of the host egress firewall",
    "not_allowlisted": "not on the allowlist",
    "rate_limited": "rate limited",
    "ip_literal": "IP address instead of a name",
    "unsupported_rule": "no OpenShell rule allows it, and DefenseClaw does not approve the rule drafted for it",
    "no_endpoints": "the rule drafted for it names no destination",
    "wildcard_destination": "wildcard destination",
    "policy_refused": "the sandbox policy refuses it",
    "admin_violation": "blocked by your organization",
    "blocklisted": "on the block list",
    "agent_proposals_disabled": "no OpenShell rule allows it, and this sandbox takes no new rules",
    "resolves_to_host": "the name leads to this machine",
    "unresolved": "the name does not resolve",
    "multiple_hosts": "the rule drafted for it names several hosts",
    "harness_background_fetch": "a background fetch of the harness, which it does without",
    "rule_limit": "the sandbox added its limit of rules this session",
    "too_many_pending": "too many approvals are waiting",
    "model_host_side": "a connection outside the model channel, which stays open; no OpenShell rule allows it",
    "host_local": "this machine",
}

# sandboxapi.metadataText: a cloud metadata or link-local destination, whatever
# refused it (the proxy's host_internal or OpenShell's missing rule).
METADATA_TEXT = "cloud metadata or link-local address, never reachable from a sandbox"

# egress.neverReach: metadata and host-service addresses outside the
# link-local range that the sandbox guard refuses as host-internal.
_NEVER_REACH = tuple(
    ipaddress.ip_network(prefix)
    for prefix in ("168.63.129.16/32", "fd20:ce::254/128", "fd00:c1::a9fe:a9fe/128", "fec0::/10")
)


def _is_token(text: str) -> bool:
    """A lower-case snake_case token (``webhook_catcher``) rather than a sentence."""
    return text.isidentifier() and text == text.lower()


def reason_label(text: str) -> str:
    """A reason or category token in plain words (sandboxapi.ReasonText); other text as is."""
    text = text.strip()
    if not _is_token(text):
        return text
    return REASON_LABELS.get(text, text.replace("_", " "))


def metadata_or_link_local(host: str) -> bool:
    """sandboxapi.metadataOrLinkLocal: a link-local or cloud metadata address, or metadata.google.internal."""
    text = host.strip().lower().strip("[]").removesuffix(".")
    if text == "metadata.google.internal":
        return True
    try:
        addr = ipaddress.ip_address(text)
    except ValueError:
        return False
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    return addr.is_link_local or any(addr.version == net.version and addr in net for net in _NEVER_REACH)


# A refused port 22 is git over SSH or ssh, which OpenShell never opens.
SSH_PORT = 22

# packs.OpenShellHostAlias: the name a sandbox reaches this machine by (a
# --host-port service, a local model endpoint).
OPENSHELL_HOST_ALIAS = "host.openshell.internal"


def ssh_blocked_text(host: str) -> str:
    """sandboxapi.SSHBlockedText: OpenShell opens no SSH out of a sandbox, which no unblock changes."""
    return f"SSH does not leave a sandbox: use an HTTPS remote (https://{host}/…)"


# sandboxapi.CategoryLargeUpload: the category of the egress.blocked events of
# the large-upload block (egress.block_large_uploads).
LARGE_UPLOAD_CATEGORY = "large_upload"


def large_upload_blocked_text(reason: str) -> str:
    """sandboxapi.LargeUploadBlockedText: the proxy's sentence, which names the threshold, as the block's words."""
    clause = reason.strip().removesuffix(".")
    if not clause:
        return "large upload blocked"
    return "large upload blocked: " + clause[:1].lower() + clause[1:]


# How a sandbox tool verdict's reason starts (gateway.sandboxVerdictReason):
# "DefenseClaw policy blocked this action (rule ID: Title)." (the host hook's
# wording, GAP-1885) or an older gateway's "Blocked by DefenseClaw rule ID:
# Title.", then advice written for the agent ("Do not retry it in another
# form."), which the feed leaves out.
_VERDICT_REASON = re.compile(
    r"^((?:Blocked|Held for approval|Flagged) by DefenseClaw (?:rule \S+.*?|policy)"
    r"|DefenseClaw (?:policy )?(?:blocked this action|needs your confirmation for this action)"
    r"(?: under your organization's policy)?(?: \(.*?\))?)\.(?:\s|$)",
    re.DOTALL,
)


def verdict_reason(text: str) -> str:
    """A tool verdict's reason without the advice addressed to the agent."""
    text = text.strip()
    match = _VERDICT_REASON.match(text)
    return match.group(1) if match else text


# A verdict_reason in the host hook's wording, with the rules it names.
_VERDICT_SUBJECT = re.compile(
    r"^DefenseClaw (?:policy )?(?:blocked this action|needs your confirmation for this action)"
    r"(?: under your organization's policy)?(?: \((.*)\))?$",
    re.DOTALL,
)


def verdict_subject(reason: str) -> str | None:
    """The rules a verdict_reason names ("rule ID: Title"; "" for none), or None for another reason."""
    match = _VERDICT_SUBJECT.match(reason)
    if not match:
        return None
    return match.group(1) or ""


_RUNNING_PHASES = frozenset({"ready", "running"})

# Every harness the Go tree runs (harness.Names()) as (connector name, display
# name, command): Claude Code and Codex, setup's defaults, first.
SANDBOX_HARNESS_SPECS: tuple[tuple[str, str, str], ...] = (
    ("claudecode", "Claude Code", "claude"),
    ("codex", "Codex", "codex"),
    ("amp", "Amp", "amp"),
    ("antigravity", "Antigravity", "agy"),
    ("copilot", "GitHub Copilot CLI", "copilot"),
    ("cursor", "Cursor Agent", "cursor-agent"),
    ("devin", "Devin CLI", "devin"),
    ("hermes", "Hermes Agent", "hermes"),
    ("kiro", "Kiro CLI", "kiro-cli-chat"),
    ("opencode", "OpenCode", "opencode"),
)
# sandboxcli.defaultHarnesses: the harnesses when sandbox.harnesses is empty.
DEFAULT_SANDBOX_HARNESSES: tuple[str, ...] = ("claudecode", "codex")
# Harness command names (what the user types; sandboxcli.ResolveHarness takes them).
_HARNESS_COMMANDS = {name: command for name, _label, command in SANDBOX_HARNESS_SPECS}
# The same table by connector name: name → (command, display name).
HARNESSES: dict[str, tuple[str, str]] = {name: (command, label) for name, label, command in SANDBOX_HARNESS_SPECS}


def resolve_harness(name: str) -> str:
    """The harness ``name`` means, as sandboxcli.ResolveHarness reads it, or "".

    A harness name (``claude-code`` normalized), its command or its display
    name, in any case.
    """
    text = name.strip().lower()
    canonical = {"claude-code": "claudecode", "claude_code": "claudecode"}.get(text, text)
    if canonical in HARNESSES:
        return canonical
    for harness, (command, display) in HARNESSES.items():
        if text in {command, display.lower(), display.lower().replace(" ", "")}:
            return harness
    return ""


def harness_command(name: str) -> str:
    """The command a harness runs as (``claudecode`` → ``claude``)."""
    return _HARNESS_COMMANDS.get(name, name)


def sandbox_keys_hint(
    view: str,
    *,
    unblock: bool = True,
    always: bool = True,
    has_rows: bool = True,
    copy: bool = False,
    policy: bool = False,
    substrate: bool = False,
) -> str:
    """The hint bar's keys for a Sandboxes view (one line at 80 columns).

    ``unblock`` and ``always`` are False when the selected feed row or ask
    does not take ``u`` or ``A``, which the line then leaves out. With no
    sandbox rows the row keys (connect, stop, delete...) can only answer
    "Select a sandbox first", so the hint lists what does work. ``copy``
    (the selected sandbox works on a copy) offers pull instead of review.
    ``policy`` (a managed computer) offers ``e`` for the user's own policy in
    the Sandboxes view, in place of ``u unblock`` (the organization decides
    what may be unblocked; ``u`` still works and explains).
    """
    if view == "sandboxes" and not has_rows:
        return "KEYS  t view | n new run | w sandboxed on/off | " + ("e policy | " if policy else "") + "r refresh"
    if view == "asks":
        return "KEYS  t view | Enter detail | a approve | " + ("A always | " if always else "") + "x reject | r refresh"
    if view == "activity":
        return (
            "KEYS  t view | Enter detail | "
            + ("u unblock | " if unblock else "")
            + "n new run | w sandboxed | r refresh"
        )
    if substrate:
        return "KEYS  t view | c connect | P pull | d delete | r refresh"
    workspace = "P pull" if copy else "R review"
    last = "e policy" if policy else "u unblock"
    return f"KEYS  t view | c connect | s stop | d delete | U undo | {workspace} | {last}"


def backend_label(name: str) -> str:
    """A sandbox backend as the panel names it: its display name, or a name this build does not know as is."""
    name = name.strip() or sandbox_backends.DEFAULT
    info = sandbox_backends.lookup(name)
    return info.label if info is not None else name


def launch_backends(status: SandboxStatus) -> tuple[str, ...]:
    """The backends the launch screen offers, the configured one first; none with one set up (no picker)."""
    if len(status.backends) < 2:
        return ()
    first = status.backend if status.backend in status.backends else status.backends[0]
    return (first, *(name for name in status.backends if name != first))


def _text(value: Any) -> str:
    return "" if value is None else str(value)


# Bidirectional controls, as the Go side (sandboxapi.DisplayText) replaces them.
_BIDI_CONTROLS = frozenset({0x061C, 0x200E, 0x200F, *range(0x202A, 0x202F), *range(0x2066, 0x206A)})
_REPLACEMENT = chr(0xFFFD)
# The longest request-access contact any surface shows (sandboxapi.MaxRequestAccessBytes).
MAX_REQUEST_ACCESS_BYTES = 512


def _safe(value: Any, limit: int = 0) -> str:
    """Text a person or the sandbox wrote, safe for the terminal.

    Like ``sandboxapi.DisplayText``: tabs and line breaks become spaces, the
    other control characters and bidirectional marks become U+FFFD. ``limit``
    cuts the text to that many UTF-8 bytes at a character boundary.
    """
    out: list[str] = []
    for ch in _text(value):
        code = ord(ch)
        if ch in "\t\n\r" or code in (0x2028, 0x2029):
            out.append(" ")
        elif code < 0x20 or code == 0x7F or 0x80 <= code <= 0x9F or code in _BIDI_CONTROLS:
            out.append(_REPLACEMENT)
        else:
            out.append(ch)
    text = "".join(out)
    if limit:
        raw = text.encode("utf-8", "replace")
        if len(raw) > limit:
            text = raw[:limit].decode("utf-8", "ignore")
    return text


def _safe_tree(value: Any) -> Any:
    """``_safe`` applied to every string of a decoded JSON value."""
    if isinstance(value, str):
        return _safe(value)
    if isinstance(value, list):
        return [_safe_tree(item) for item in value]
    if isinstance(value, dict):
        return {key: _safe_tree(item) for key, item in value.items()}
    return value


def _int(value: Any) -> int:
    try:
        return int(value or 0)
    except (TypeError, ValueError):
        return 0


def _time(value: Any) -> datetime | None:
    text = _text(value).strip()
    if not text or text.startswith("0001-01-01"):
        return None
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def _dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _list(value: Any) -> list[Any]:
    return value if isinstance(value, list) else []


def format_duration(seconds: int) -> str:
    """``59s``, ``12m``, ``3h05m``, ``2d04h``."""
    seconds = max(0, int(seconds))
    if seconds < 60:
        return f"{seconds}s"
    minutes, _ = divmod(seconds, 60)
    if minutes < 60:
        return f"{minutes}m"
    hours, minutes = divmod(minutes, 60)
    if hours < 24:
        return f"{hours}h{minutes:02d}m"
    days, hours = divmod(hours, 24)
    return f"{days}d{hours:02d}h"


def host_port(host: str, port: int) -> str:
    """sandboxapi.HostPort: the host, with its port unless that is 443 (HTTPS)
    or unknown. Plain HTTP reads host:80, so an HTTPS and an HTTP refusal of
    one host are told apart. An IPv6 literal with its port is bracketed
    ("[fd00:ec2::254]:80"; "fd00:ec2::254:80" is another address)."""
    if port and port != 443:
        if ":" in host and not host.startswith("["):
            host = "[" + host + "]"  # plain data (callers escape it), not a Rich tag
        return f"{host}:{port}"
    return host


def normalize_host(host: str) -> str:
    """triage.NormalizeHost: lower case, no brackets, no trailing dot."""
    text = host.strip().lower()
    if text.startswith("[") and text.endswith("]"):
        text = text[1:-1]
    return text.removesuffix(".")


def host_matches(pattern: str, host: str) -> bool:
    """Whether an unblock pattern covers ``host`` (exact, or ``*.`` for subdomains)."""
    pattern, host = normalize_host(pattern), normalize_host(host)
    if not pattern or not host:
        return False
    if pattern.startswith("*."):
        return host.endswith(pattern[1:])
    return pattern == host


def _paths_overlap(a: str, b: str) -> bool:
    """workspace.Overlaps: the same folder, or one inside the other."""
    a, b = a.rstrip(os.sep) or os.sep, b.rstrip(os.sep) or os.sep
    return a == b or a.startswith(b.rstrip(os.sep) + os.sep) or b.startswith(a.rstrip(os.sep) + os.sep)


def fit(text: str, width: int) -> str:
    """``text`` cut to ``width`` characters with an ellipsis (0 keeps it whole)."""
    if width <= 0 or len(text) <= width:
        return text
    return text[: max(0, width - 1)].rstrip() + "…"


@dataclass(frozen=True)
class NestedRepoRow:
    kind: str
    path: str
    quarantined: str = ""
    error: str = ""

    @property
    def line(self) -> str:
        if self.kind == "gitlink":
            return f"gitlink added to the index: {self.path}"
        if self.error:
            return f"new git repository at {self.path} (not quarantined: {self.error})"
        return f"new git repository at {self.path} quarantined as {self.quarantined}"


@dataclass(frozen=True)
class SandboxRow:
    """One sandbox as ``GET /api/v1/sandbox/sandboxes`` describes it."""

    name: str
    harness: str = ""
    harness_name: str = ""
    # The sandbox backend it runs on; empty from a daemon of a release
    # before backends, which ran OpenShell only.
    backend: str = ""
    phase: str = ""
    pack: str = ""
    profile: str = ""
    workdir_mode: str = ""
    project: str = ""
    workdir: str = ""
    yolo: bool = False
    uptime_seconds: int = 0
    created_at: datetime | None = None
    destinations: int = 0
    blocked: int = 0
    # The AI destinations by the kinds `sandbox destinations` names: the
    # model provider, the harness's vendor, and shadow AI (other AI APIs,
    # inference-shaped hosts).
    model_providers: int = 0
    harness_vendor: int = 0
    shadow_ai: int = 0
    pending_approvals: int = 0
    tool_calls: int = 0
    tool_blocked: int = 0
    tool_asked: int = 0
    # The hook verdicts per hook event, as the harness names it, the most
    # frequent first; other_hook_events counts those past the daemon's cap.
    hook_events: tuple[tuple[str, int], ...] = ()
    other_hook_events: int = 0
    last_blocked: str = ""
    tampered: int = 0
    hooks_silent: bool = False
    # The session's hooks do not reach DefenseClaw (they fail closed, so the
    # harness can do nothing), and why; hook requests OpenShell refused.
    hooks_unreachable: bool = False
    unreachable_reason: str = ""
    ingress_refused: int = 0
    # OpenShell refused the session's requests because its conversation holds
    # a credential placeholder (GAP-0354): a new conversation is the way on.
    placeholder_refused: bool = False
    # Hook posts DefenseClaw answered with an error (a refused route, the
    # rate limit): each failed closed, so the harness did not do it.
    hook_failed: int = 0
    last_hook_failure: str = ""
    # The last failure was a hook post of a conversation OpenShell refuses for
    # its credential placeholder, not DefenseClaw's answer; hooks_answered_at
    # is the first verdict after it (GAP-0377).
    hook_failure_placeholder: bool = False
    hooks_answered_at: datetime | None = None
    orphaned: bool = False
    undo_available: bool = False
    # The user kept the last session's changes (the daemon's accept): the
    # next start takes a new undo point, whoever starts the sandbox.
    undo_accepted: bool = False
    nested_repos: tuple[NestedRepoRow, ...] = ()
    warnings: tuple[str, ...] = ()
    violations: tuple[str, ...] = ()
    # The harness image, tagged as "sandbox image list" shows it. Not the
    # run image a MicroVM boots (defenseclaw.invalid/sandbox-run:...), a
    # name no other view shows (GAP-0188).
    image: str = ""
    # The sandbox's processes are sampled while it runs (observe.process_tree).
    process_tree: bool = False
    # The repository policy (.defenseclaw/sandbox.yaml) its posture includes,
    # and the settings it made stricter; the banner names both (GAP-0244).
    repo_policy: bool = False
    repo_tightened: tuple[str, ...] = ()

    @property
    def repo_policy_text(self) -> str:
        """The repository policy as the launch banner words it, or ""."""
        if not self.repo_policy:
            return ""
        if not self.repo_tightened:
            return f"{REPO_POLICY_PATH}: the policy is as strict already"
        settings = "1 setting" if len(self.repo_tightened) == 1 else f"{len(self.repo_tightened)} settings"
        return f"{REPO_POLICY_PATH}: tightened {settings} ({', '.join(self.repo_tightened)})"

    @property
    def running(self) -> bool:
        return self.phase.lower() in _RUNNING_PHASES

    @property
    def copy_mode(self) -> bool:
        """The sandbox works on a copy: pull brings its work back, and undo reverts the last ``pull --apply``."""
        return self.workdir_mode == "copy"

    @property
    def harness_label(self) -> str:
        return self.harness_name or self.harness or "-"

    @property
    def policy_label(self) -> str:
        pack = self.pack or "-"
        if self.profile and self.profile != self.pack:
            return f"{pack}/{self.profile}"
        return pack

    @property
    def uptime_text(self) -> str:
        if not self.running:
            return "-"
        return format_duration(self.uptime_seconds)

    @property
    def hook_events_text(self) -> str:
        """``PreToolUse 12 · PostToolUse 11 · Stop 2``, as ``sandbox status`` shows it."""
        parts = [f"{name} {count}" for name, count in self.hook_events]
        if self.other_hook_events:
            parts.append(f"other events {self.other_hook_events}")
        return " · ".join(parts)

    @property
    def hook_failure_alert(self) -> str:
        """The failed hook calls, as the daemon's hook.failed event words them."""
        if not self.hook_failed:
            return ""
        if self.hook_failed == 1:
            line = "1 hook call failed, so the harness's action was blocked (hooks fail closed)"
            answered = "DefenseClaw answered"
        else:
            line = f"{self.hook_failed} hook calls failed, so the harness's actions were blocked (hooks fail closed)"
            answered = "DefenseClaw last answered"
        if self.hook_failure_placeholder:
            answered = "the last was a hook post of a conversation OpenShell refuses for its credential placeholder:"
        line += f"; {answered} {self.last_hook_failure}" if self.last_hook_failure else ""
        if self.hooks_answered_at:
            line += f"; hooks answered again since {self.hooks_answered_at.astimezone().strftime('%H:%M:%S')}"
        return line

    @property
    def alerts(self) -> tuple[str, ...]:
        """Plain alert lines: hook tamper, planted repositories, failing or silent hooks."""
        out: list[str] = []
        if self.tampered:
            out.append(f"hook tamper: {self.tampered} tool call(s) ran without a DefenseClaw verdict")
        out.extend(repo.line for repo in self.nested_repos)
        if self.hooks_unreachable:
            why = f" ({self.unreachable_reason})" if self.unreachable_reason else ""
            out.append(f"{HOOKS_UNREACHABLE_WARNING}{why}. Run: defenseclaw sandbox doctor")
        elif self.ingress_refused:
            out.append(f"OpenShell refused {self.ingress_refused} hook request(s) to DefenseClaw")
        if self.placeholder_refused:
            out.append(
                "OpenShell refuses this conversation's requests: it holds a sandbox credential placeholder; "
                f"start a new conversation (defenseclaw sandbox connect {self.name}, without --continue)"
            )
        if self.hook_failed:
            out.append(self.hook_failure_alert)
        if self.hooks_silent:
            out.append("hooks are silent: the harness is active but no DefenseClaw hook has been heard")
        if self.orphaned:
            out.append("no DefenseClaw binding: its hooks cannot authenticate; delete it and run again")
        return tuple(out)

    @property
    def alert_badge(self) -> str:
        return self.badge()

    def badge(self, *, short: bool = False) -> str:
        """The Alerts cell; ``short`` (a narrow table) says unreachable as `sandbox list` does (GAP-0163)."""
        parts = []
        if self.tampered:
            parts.append("tamper")
        if self.nested_repos:
            parts.append("nested repo")
        if self.hooks_unreachable:
            parts.append("unreachable" if short else "hooks unreachable")
        if self.hook_failed:
            parts.append("hook errors")
        if self.hooks_silent:
            parts.append("silent")
        if self.orphaned:
            parts.append("orphaned")
        return ", ".join(parts) or "-"


def _fit_last_cell(
    columns: tuple[str, ...], rows: tuple[tuple[str, ...], ...], width: int
) -> tuple[tuple[str, ...], ...]:
    """Rows whose last cell (Alerts) ends in "…" where the other columns leave
    it too little of ``width``: the screen edge cut "hooks unreachable" to
    "hooks unre" at 80x24 (GAP-0163). DataTable pads every cell by one
    column a side; the last column's right pad may be cut."""
    if width <= 0 or not rows:
        return rows
    widths = [max(map(len, column)) for column in zip(columns, *rows, strict=True)]
    room = max(len(columns[-1]), width - sum(cells + 2 for cells in widths[:-1]) - 1)
    if widths[-1] <= room:
        return rows
    return tuple(
        (*row[:-1], row[-1] if len(row[-1]) <= room else row[-1][: room - 1].rstrip(" ,") + "…") for row in rows
    )


def _tool_calls_text(row: SandboxRow) -> str:
    """The Tool calls column: "57", "57 (1 blocked)" or "57 (1 blocked, 2 asked)"."""
    counts = [f"{n} {what}" for n, what in ((row.tool_blocked, "blocked"), (row.tool_asked, "asked")) if n]
    return f"{row.tool_calls} ({', '.join(counts)})" if counts else str(row.tool_calls)


def _hook_events(raw: Any) -> tuple[tuple[str, int], ...]:
    """The ``hooks.events`` counts, the most frequent first, then by name."""
    counts = [(_text(name), _int(count)) for name, count in _dict(raw).items()]
    return tuple(sorted((c for c in counts if c[0] and c[1] > 0), key=lambda c: (-c[1], c[0])))


def decode_sandbox(raw: Any) -> SandboxRow | None:
    item = _dict(raw)
    name = _text(item.get("name")).strip()
    if not name:
        return None
    hooks = _dict(item.get("hooks"))
    egress = _dict(item.get("egress"))
    snapshot = _dict(item.get("snapshot"))
    nested = tuple(
        NestedRepoRow(
            kind=_text(repo.get("kind")),
            path=_text(repo.get("path")),
            quarantined=_text(repo.get("quarantined")),
            error=_text(repo.get("error")),
        )
        for repo in (_dict(r) for r in _list(item.get("nested_repos")))
        if repo.get("path")
    )
    violations = tuple(_text(_dict(v).get("message") or _dict(v).get("detail")) for v in _list(item.get("violations")))
    return SandboxRow(
        name=name,
        harness=_text(item.get("harness")),
        harness_name=_text(item.get("harness_name")),
        backend=_safe(item.get("backend")).strip(),
        phase=_text(item.get("phase")).lower(),
        pack=_text(item.get("pack")),
        profile=_text(item.get("profile")),
        workdir_mode=_text(item.get("workdir_mode")),
        project=_text(item.get("project")),
        workdir=_text(item.get("workdir")),
        yolo=bool(item.get("yolo")),
        uptime_seconds=_int(item.get("uptime_seconds")),
        created_at=_time(item.get("created_at")),
        destinations=_int(egress.get("destinations")),
        blocked=_int(egress.get("blocked")),
        model_providers=_int(egress.get("model_providers")),
        harness_vendor=_int(egress.get("harness_vendor")),
        shadow_ai=_int(egress.get("shadow_ai")),
        pending_approvals=_int(item.get("pending_approvals")),
        tool_calls=_int(hooks.get("tool_calls")),
        tool_blocked=_int(hooks.get("tool_blocked")),
        tool_asked=_int(hooks.get("tool_asked")),
        hook_events=_hook_events(hooks.get("events")),
        other_hook_events=_int(hooks.get("other_events")),
        last_blocked=_text(hooks.get("last_blocked")),
        tampered=_int(hooks.get("tampered")),
        hooks_silent=bool(hooks.get("silent")),
        hooks_unreachable=bool(hooks.get("unreachable")),
        unreachable_reason=_text(hooks.get("unreachable_reason")),
        ingress_refused=_int(hooks.get("ingress_refused")),
        placeholder_refused=bool(hooks.get("placeholder_refused_at")),
        hook_failed=_int(hooks.get("hook_failed")),
        last_hook_failure=_text(hooks.get("last_hook_failure")),
        hook_failure_placeholder=_text(hooks.get("last_hook_failure_cause")) == "credential_placeholder_refused",
        hooks_answered_at=_time(hooks.get("hooks_answered_at")),
        orphaned=bool(item.get("orphaned")),
        undo_available=bool(snapshot) and _time(snapshot.get("undone_at")) is None,
        undo_accepted=bool(snapshot) and _time(snapshot.get("accepted_at")) is not None,
        nested_repos=nested,
        warnings=tuple(_text(w) for w in _list(item.get("warnings")) if w),
        violations=tuple(v for v in violations if v),
        image=_text(item.get("image")),
        process_tree=bool(item.get("process_tree")),
        repo_policy=bool(_dict(item.get("repo_policy"))),
        repo_tightened=tuple(_text(s) for s in _list(_dict(item.get("repo_policy")).get("tightened")) if _text(s)),
    )


# PROCESS_TREE_LINES bounds the process tree the sandbox detail shows.
PROCESS_TREE_LINES = 12


def process_tree_lines(payload: Any, *, limit: int = PROCESS_TREE_LINES, width: int = 72) -> tuple[str, ...]:
    """The sandbox detail's process tree (``GET /sandboxes/{name}/processes``).

    Each process sits under its parent; a process whose parent is not listed
    starts a tree of its own. At most ``limit`` lines of ``width`` characters:
    the agent chooses its processes' names and arguments.
    """
    procs = [p for p in (_dict(x) for x in _list(_dict(payload).get("processes"))) if _int(p.get("pid")) > 0]
    by_pid = {_int(p.get("pid")): p for p in procs}
    children: dict[int, list[dict[str, Any]]] = {}
    roots: list[dict[str, Any]] = []
    for proc in procs:
        pid, ppid = _int(proc.get("pid")), _int(proc.get("ppid"))
        if ppid in by_pid and ppid != pid:
            children.setdefault(ppid, []).append(proc)
        else:
            roots.append(proc)
    lines: list[str] = []
    seen: set[int] = set()

    def walk(proc: dict[str, Any], depth: int) -> None:
        pid = _int(proc.get("pid"))
        if pid in seen or depth > 32:
            return
        seen.add(pid)
        command = _text(proc.get("cmdline")) or _text(proc.get("comm")) or "?"
        line = f"{'  ' * depth}{pid} {command}"
        lines.append(line if len(line) <= width else line[: width - 1] + "…")
        for child in sorted(children.get(pid, []), key=lambda p: _int(p.get("pid"))):
            walk(child, depth + 1)

    for root in sorted(roots, key=lambda p: _int(p.get("pid"))):
        walk(root, 0)
    if len(lines) > limit:
        more = len(lines) - limit
        lines = lines[:limit] + [f"...and {more} more (defenseclaw sandbox ps --tree)"]
    return tuple(lines)


@dataclass(frozen=True)
class ActivityRow:
    """One activity-feed event."""

    seq: int
    time: datetime | None
    kind: str
    sandbox: str = ""
    # The feed that numbered seq: a restarted daemon numbers from one again
    # under another epoch.
    epoch: str = ""
    host: str = ""
    port: int = 0
    category: str = ""
    reason: str = ""
    message: str = ""
    unblockable: bool = False
    approval_id: str = ""
    tool: str = ""
    severity: str = ""
    bytes_up: int = 0
    # The refusals like this one folded into it ("(and N more like it)").
    repeats: int = 0
    # An unblock (or an approved ask for the same host) lifted this block
    # since it happened; ``lifted_by`` says which.
    unblocked: bool = False
    lifted_by: str = ""

    @property
    def key(self) -> tuple[Any, ...]:
        """What tells this event apart from every other, across daemon restarts too."""
        return (self.epoch, self.seq, self.time, self.kind, self.sandbox, self.host, self.port)

    @property
    def blocked_destination(self) -> bool:
        return self.kind == "egress.blocked" and bool(self.host)

    @property
    def glyph(self) -> str:
        # Tool blocks get their own glyph: u lifts only blocked destinations (✗).
        return {
            "egress.allowed": "✓",
            "egress.blocked": "✗",
            "egress.unblocked": "↺",
            "egress.large_upload": "⚠",
            "approval.requested": "?",
            "approval.resolved": "·",
            "tool.blocked": "⊘",
            "tool.asked": "?",
            "hook.blocked": "⊘",
            "hook.failed": "✗",
            "finding": "⚠",
            "sandbox.lifecycle": "·",
            "workspace": "·",
            "dropped": "…",
        }.get(self.kind, "·")

    @property
    def why(self) -> str:
        """The block's category or reason in plain words ("webhook catcher"), as
        sandboxcli.activityLine words it: SSH first, then a large upload, then
        a metadata or link-local host by name whatever refused it."""
        if self.kind == "egress.blocked" and self.port == SSH_PORT and self.host:
            return ssh_blocked_text(self.host)
        if self.category == LARGE_UPLOAD_CATEGORY:
            return large_upload_blocked_text(self.reason)
        token = self.category or self.reason
        if token.strip() and metadata_or_link_local(self.host):
            return METADATA_TEXT
        return reason_label(token)

    @property
    def explanation(self) -> str:
        """Why DefenseClaw blocked the destination, in a sentence when the daemon sent one."""
        reason = self.reason.strip()
        if reason and not _is_token(reason):
            return reason
        return self.why

    @property
    def summary(self) -> str:
        """The display line, without the glyph the daemon's message may carry."""
        text = self.message.strip()
        if text[:1] in {"✓", "✗", "⚠", "?", "↺", "⊘"}:
            text = text[1:].strip()
        if self.kind == "egress.allowed":
            if self.host == OPENSHELL_HOST_ALIAS and self.port > 0:
                # As sandboxcli.activityLine words it (GAP-0154, GAP-0182).
                return f"{host_port(self.host, self.port)} (port {self.port} on this machine)"
            return host_port(self.host, self.port) or text
        if self.kind == "egress.blocked":
            if not self.host:
                return text or reason_label(self.reason) or "a destination was blocked"
            why = self.why
            more = f" (and {self.repeats} more like it)" if self.repeats > 0 else ""
            return host_port(self.host, self.port) + (f" ({why})" if why else "") + more
        if self.kind == "approval.requested":
            # The daemon's message is a whole sentence ("the sandbox asks to
            # reach port 5432 on your machine"), as the Go CLI prints it; a
            # triage reason that does not say what is asked ("approvals are
            # manual for the strict profile") gets the destination first.
            where = host_port(self.host, self.port)
            if text and (not self.host or self.host in text or "asks to reach" in text):
                return text
            if text:
                return f"asks to reach {where} ({text})"
            return "asks to reach " + (where or "a destination")
        if self.kind == "tool.blocked":
            tool = self.tool or "tool call"
            reason = verdict_reason(self.reason)
            if (subject := verdict_subject(reason)) is not None:
                return f"{tool} blocked by DefenseClaw" + (f" {subject}" if subject else "")
            if reason.startswith("Blocked by "):
                return f"{tool} blocked by {reason.removeprefix('Blocked by ')}"
            return f"{tool} blocked" + (f": {reason}" if reason else "")
        if self.kind == "tool.asked":
            reason = verdict_reason(self.reason)
            if (subject := verdict_subject(reason)) is not None:
                reason = f"DefenseClaw {subject}" if subject else "DefenseClaw policy"
            return f"{self.tool or 'tool call'} asked for your confirmation" + (f": {reason}" if reason else "")
        if self.kind == "sandbox.lifecycle":
            return text or f"now {self.message or self.reason or 'changed'}"
        return text or self.reason or self.kind

    @property
    def time_text(self) -> str:
        if self.time is None:
            return "--:--:--"
        return self.time.astimezone().strftime("%H:%M:%S")


def decode_activity(raw: Any) -> ActivityRow | None:
    item = _dict(raw)
    kind = _text(item.get("kind"))
    if not kind:
        return None
    message = _text(item.get("message"))
    if kind == "sandbox.lifecycle" and not message:
        phase = _text(item.get("phase")).lower()
        message = f"now {phase}" if phase else ""
    port = _int(item.get("port"))
    return ActivityRow(
        seq=_int(item.get("seq")),
        time=_time(item.get("time")),
        kind=kind,
        sandbox=_text(item.get("sandbox")),
        epoch=_text(item.get("epoch")),
        host=_text(item.get("host")),
        port=port,
        category=_text(item.get("category")),
        reason=_text(item.get("reason")),
        message=message,
        # No unblock opens SSH out of a sandbox (sandboxcli.sshPort).
        unblockable=bool(item.get("unblockable")) and not (kind == "egress.blocked" and port == SSH_PORT),
        approval_id=_text(item.get("approval_id")),
        tool=_text(item.get("tool")),
        severity=_text(item.get("severity")),
        bytes_up=_int(item.get("bytes_up")),
        repeats=_int(item.get("repeats")),
    )


def _approved(row: ActivityRow) -> bool:
    """Whether an approval.resolved event says OpenShell applied the approval.

    Its reason is then who approved it (manager.actorOperator,
    actorAutomatic); a rejection or a failed apply carries another reason.
    """
    return row.reason in {"operator", "automatic"} and row.message.strip().startswith("approved")


@dataclass(frozen=True)
class AskRow:
    """One rare ask (a draft proposal triage would not decide on its own)."""

    id: str
    sandbox: str
    kind: str = ""
    host: str = ""
    port: int = 0
    binary: str = ""
    endpoints: tuple[str, ...] = ()
    risky: bool = False
    reason: str = ""
    rationale: str = ""
    security_notes: str = ""
    hit_count: int = 0
    status: str = ""
    created_at: datetime | None = None
    allowed_ips: tuple[str, ...] = ()
    endpoint_hosts: tuple[str, ...] = ()

    @property
    def destination(self) -> str:
        return host_port(self.host, self.port) if self.host else "-"

    @property
    def kind_label(self) -> str:
        return {"host_port": "port on this machine", "network_rule": "network"}.get(self.kind, self.kind or "-")

    @property
    def always_refusal(self) -> str:
        """Why "always" is not offered for this ask, or "".

        The daemon opens a port on this machine, a private or IP-literal
        address, and a proposal with allowed IPs for one sandbox only
        (manager.alwaysApprovable); ``risky`` marks exactly that reach.
        """
        hosts = self.endpoint_hosts or ((self.host,) if self.host else ())
        if self.kind == "host_port" or any(_host_local(host) for host in hosts):
            port = f" {self.port}" if self.port else ""
            return f"a port on this machine opens for this sandbox only (future sandboxes: run with --host-port{port})"
        if self.risky or self.allowed_ips or any(_ip_literal(host) for host in hosts):
            return "private, IP-literal and host-local destinations open for this sandbox only"
        return ""

    @property
    def short_reason(self) -> str:
        """The reason without the destination the row already shows, for narrow tables."""
        text = self.reason.strip()
        for pattern, short in _SHORT_ASK_REASONS:
            match = pattern.search(text)
            if match:
                return short.format(*match.groups())
        return text

    @property
    def binary_name(self) -> str:
        return os.path.basename(self.binary.rstrip("/")) or self.binary


# triage.go's ask sentences, shortened to what they add to the destination.
_SHORT_ASK_REASONS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"on your private network"), "private network"),
    (re.compile(r"reach port \S+ on your machine"), "port on this machine"),
    (re.compile(r"is not on the allowlist"), "not on the allowlist"),
    (re.compile(r"approvals are manual for the (\S+) profile"), "manual approvals ({0})"),
    (re.compile(r"the (\S+) profile has no web egress"), "no web egress ({0})"),
    (re.compile(r"^OpenShell's policy advisor flagged"), "flagged by OpenShell"),
)


def _host_local(host: str) -> bool:
    """triage.IsHostLocal: this machine's names and loopback or unspecified addresses."""
    text = normalize_host(host)
    if text in {"localhost", OPENSHELL_HOST_ALIAS, "host.docker.internal", "gateway.docker.internal"}:
        return True
    if text.endswith(".localhost"):
        return True
    try:
        address = ipaddress.ip_address(text)
    except ValueError:
        return False
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        address = address.ipv4_mapped
    return address.is_loopback or address.is_unspecified


def _ip_literal(host: str) -> bool:
    try:
        ipaddress.ip_address(normalize_host(host))
    except ValueError:
        return False
    return True


def decode_ask(raw: Any) -> AskRow | None:
    item = _dict(raw)
    ask_id = _text(item.get("id")).strip()
    if not ask_id:
        return None
    raw_endpoints = [e for e in (_dict(x) for x in _list(item.get("endpoints"))) if e.get("host")]
    endpoints = tuple(host_port(_text(e.get("host")), _int(e.get("port"))) for e in raw_endpoints)
    return AskRow(
        id=ask_id,
        sandbox=_text(item.get("sandbox")),
        kind=_text(item.get("kind")),
        host=_text(item.get("host")),
        port=_int(item.get("port")),
        binary=_text(item.get("binary")),
        endpoints=endpoints,
        risky=bool(item.get("risky")),
        reason=_text(item.get("reason")),
        rationale=_text(item.get("rationale")),
        security_notes=_text(item.get("security_notes")),
        hit_count=_int(item.get("hit_count")),
        status=_text(item.get("status")),
        created_at=_time(item.get("created_at")),
        allowed_ips=tuple(_text(ip) for ip in _list(item.get("allowed_ips")) if ip),
        endpoint_hosts=tuple(_text(e.get("host")) for e in raw_endpoints),
    )


@dataclass(frozen=True)
class ManagedPolicy:
    """The ``managed`` part of the status: the caller's own sandbox policy.

    It is the policy as the managed gateway resolved it for this account; it
    names no other account (sandboxapi.ManagedStatus).
    """

    profile: str = ""
    description: str = ""
    provisional: bool = False
    effective_digest: str = ""
    updated_at: datetime | None = None
    request_access: str = ""
    install_mode: str = ""
    driver: str = ""
    openshell_version: str = ""
    pending_restart: bool = False
    unavailable: str = ""
    # The account's profile refuses sandboxes (managed.account_denied): the
    # account-wide verdict ``sandbox run`` refuses with.
    account_denied: bool = False


def decode_managed(raw: Any) -> ManagedPolicy | None:
    """The status's ``managed`` object, or None when the computer is not managed."""
    if not isinstance(raw, dict):
        return None
    return ManagedPolicy(
        profile=_safe(raw.get("profile")),
        description=_safe(raw.get("description")),
        provisional=bool(raw.get("provisional")),
        effective_digest=_text(raw.get("effective_digest")),
        updated_at=_time(raw.get("updated_at")),
        request_access=_safe(raw.get("request_access"), MAX_REQUEST_ACCESS_BYTES),
        install_mode=_safe(raw.get("install_mode")),
        driver=_safe(raw.get("driver")),
        openshell_version=_safe(raw.get("openshell_version")),
        pending_restart=bool(raw.get("pending_restart")),
        unavailable=_safe(raw.get("unavailable")),
        account_denied=raw.get("account_denied") is True,
    )


@dataclass(frozen=True)
class SandboxStatus:
    """``GET /api/v1/sandbox/status``."""

    loaded: bool = False
    enabled: bool = False
    available: bool = False
    reason: str = ""
    gateway: str = ""
    ingress_addr: str = ""
    egress_addr: str = ""
    pack: str = ""
    profile: str = ""
    admin_configured: bool = False
    admin_authority: str = ""
    admin_detail: str = ""
    sandboxes: int = 0
    running: int = 0
    pending_approvals: int = 0
    # What holds this machine's OpenShell gateway port while sandboxes are
    # off for this account and another account's process holds it (GAP-0307).
    gateway_elsewhere: str = ""
    # gateway.driver: the compute driver the gateway runs ("docker", "vm");
    # empty from a daemon older than the field, or before a gateway answered.
    driver: str = ""
    # The configured sandbox backend and the backends set up for the
    # account; empty from a daemon of a release before backends.
    backend: str = ""
    backends: tuple[str, ...] = ()
    # The caller's own policy on a managed computer (``managed`` of the
    # status), None everywhere else.
    managed: ManagedPolicy | None = None

    @property
    def copy_only_note(self) -> str:
        """Why every new run works on a copy (the gateway's driver mounts no host folders), or ""."""
        if not self.driver or compute_driver(self.driver).host_mounts:
            return ""
        return f"{compute_driver(self.driver).label} sandboxes work on a copy; pull (P) brings the changes back."


def decode_status(raw: Any) -> SandboxStatus:
    item = _dict(raw)
    gateway = _dict(item.get("gateway"))
    admin = _dict(item.get("admin"))
    gateway_text = ""
    driver = _text(gateway.get("driver")).strip()
    if gateway:
        version = _text(gateway.get("version"))
        gateway_text = "OpenShell" + (f" {version}" if version else "") + f" gateway {_text(gateway.get('name'))}"
        notes = [compute_driver(driver).label] if driver else []
        if gateway.get("healthy") is False:
            notes.append("unhealthy")
        if notes:
            gateway_text += f" ({', '.join(notes)})"
    return SandboxStatus(
        loaded=True,
        enabled=bool(item.get("enabled")),
        available=bool(item.get("available")),
        reason=_text(item.get("reason")),
        gateway_elsewhere=_text(item.get("gateway_elsewhere")),
        gateway=gateway_text.strip(),
        driver=driver,
        backend=_safe(item.get("backend")).strip(),
        backends=tuple(name for name in (_safe(b).strip() for b in _list(item.get("backends"))) if name),
        ingress_addr=_text(item.get("ingress_addr")),
        egress_addr=_text(item.get("egress_addr")),
        pack=_text(item.get("pack")),
        profile=_text(item.get("profile")),
        admin_configured=bool(admin.get("configured")),
        admin_authority=_text(admin.get("authority")),
        admin_detail=_text(admin.get("detail")),
        sandboxes=_int(item.get("sandboxes")),
        running=_int(item.get("running")),
        pending_approvals=_int(item.get("pending_approvals")),
        managed=decode_managed(item.get("managed")),
    )


@dataclass(frozen=True)
class AdminPolicy:
    """The sandbox.admin switches the panel honours before asking the daemon."""

    allow_unblock: bool | None = None
    allowed_harnesses: tuple[str, ...] = ()

    @property
    def unblock_refused(self) -> bool:
        return self.allow_unblock is False


def admin_policy_from_config(cfg: object | None) -> AdminPolicy:
    """The sandbox.admin switches of a computer the user administers.

    A managed computer's policy is not the user's to read from config.yaml:
    there the daemon answers (``admin_policy_from_explain``), so this reads
    nothing.
    """
    mode = str(getattr(cfg, "deployment_mode", "") or "").strip().lower()
    if mode in {"managed_enterprise", "managed"}:
        return AdminPolicy()
    openshell = getattr(cfg, "sandbox", None)
    admin = getattr(openshell, "admin", None)
    if admin is None:
        return AdminPolicy()
    allow_unblock = getattr(admin, "allow_unblock", None)
    harnesses = getattr(admin, "allowed_harnesses", None) or ()
    return AdminPolicy(
        allow_unblock=allow_unblock if isinstance(allow_unblock, bool) else None,
        allowed_harnesses=tuple(str(h) for h in harnesses if str(h).strip()),
    )


def admin_policy_from_explain(managed: Any) -> AdminPolicy:
    """The caller's own switches from the daemon's managed explain."""
    item = _dict(managed)
    allow_unblock = item.get("allow_unblock")
    return AdminPolicy(
        allow_unblock=allow_unblock if isinstance(allow_unblock, bool) else None,
        allowed_harnesses=tuple(_text(h) for h in _list(item.get("allowed_harnesses")) if _text(h).strip()),
    )


def _ago(when: datetime | None, now: datetime | None = None) -> str:
    """"2 min ago" for a time, or "" without one."""
    if when is None:
        return ""
    seconds = int(((now or datetime.now(timezone.utc)) - when).total_seconds())
    if seconds < 60:
        return "just now"
    if seconds < 3600:
        return f"{seconds // 60} min ago"
    if seconds < 48 * 3600:
        return f"{seconds // 3600} h ago"
    return f"{seconds // 86400} days ago"


def _and_list(words: list[str]) -> str:
    if len(words) <= 1:
        return "".join(words)
    return ", ".join(words[:-1]) + " and " + words[-1]


def _host_list(hosts: list[str], limit: int = 4) -> str:
    shown = ", ".join(hosts[:limit])
    return shown + (f" (+{len(hosts) - limit} more)" if len(hosts) > limit else "")


def _substrate_only(runtimes: Any) -> bool:
    """A floor's runtimes that leave Agent Substrate only (Go SubstrateOnly)."""
    names = [_text(v) for v in _list(runtimes)]
    return bool(names) and "openshell" not in names and "substrate" in names


def _no_managed_runtime(runtimes: Any) -> bool:
    """A floor with no runtime usable by an agent on this managed computer."""
    names = [_text(v) for v in _list(runtimes)]
    return bool(names) and "openshell" not in names and "substrate" not in names


def managed_policy_pairs(explain: dict[str, Any], now: datetime | None = None) -> tuple[tuple[str, str], ...]:
    """The caller's own sandbox policy as label/value pairs.

    The same rows ``defenseclaw sandbox policy explain`` prints (plan section
    7.1); ``explain`` is the ``managed`` object of ``policy/explain``. Rows with
    nothing to say are left out.
    """
    if not explain:
        return ()
    explain = _safe_tree(explain)
    pairs: list[tuple[str, str]] = []
    profile = _text(explain.get("profile")) or "(your organization's floor)"
    match = _text(explain.get("match"))
    group = _text(explain.get("matched_group"))
    how = f"your group {group}" if match == "group" and group else ("one of your groups" if match == "group" else _MATCH_TEXT.get(match, match))
    text = f"{profile}   matched: {how}"
    if explain.get("provisional"):
        text += "; provisional until your directory answers"
    pairs.append(("Profile", text))
    if description := _text(explain.get("description")).strip():
        pairs.append(("", description))

    required = [harness_command(_text(name)) for name in _list(explain.get("required_for"))]
    if explain.get("allowed") is False:
        pairs.append(("Sandboxes", "your organization doesn't allow sandboxes for you"))
        if required and explain.get("host_run_gate") == "exempt":
            pairs.append((
                "Required",
                "your account is exempt from enrollment (enterprise.enrollment.exempt_users), so required_for doesn't apply to you: "
                f"{_and_list(required)} may run on this computer outside a sandbox, where their calls are still inspected and logged",
            ))
    elif required and explain.get("host_run_gate") == "exempt":
        pairs.append((
            "Required",
            "your account is exempt from enrollment (enterprise.enrollment.exempt_users), so required_for doesn't apply to you: "
            f"{_and_list(required)} may also run on this computer outside a sandbox, where their calls are still inspected and logged",
        ))
    elif required and _substrate_only(explain.get("runtimes")):
        # runtimes: [substrate] (E26): the launcher runs them in an Agent
        # Substrate actor, never on this computer.
        pairs.append((
            "Required",
            f"{_and_list(required)} run only on Agent Substrate, not on this computer: "
            f"start one with defenseclaw substrate run {required[0]}",
        ))
    elif required and _no_managed_runtime(explain.get("runtimes")):
        pairs.append(("Required", f"{_and_list(required)} cannot run on this managed computer: no allowed sandbox runtime is available here"))
    elif required:
        required_text = f"{_and_list(required)} run only in a sandbox on this computer"
        if explain.get("when_unavailable") == "alert":
            required_text += "; where sandboxes can't run they are allowed and your administrators are alerted"
        pairs.append(("Required", required_text))
    else:
        pairs.append(("Required", "no agent has to run in a sandbox"))
    harnesses = [harness_command(_text(name)) for name in _list(explain.get("allowed_harnesses"))]
    if harnesses:
        pairs.append(("Agents", f"only {_and_list(harnesses)} may run in a sandbox"))
    credentials = [_text(name) for name in _list(explain.get("allowed_credentials"))]
    if credentials == ["none"]:
        pairs.append(("Credentials", "no credentials go into a sandbox"))
    elif credentials:
        pairs.append(("Credentials", f"only {_and_list(credentials)} may go into a sandbox"))

    allow_only = [_text(h) for h in _list(explain.get("egress_allow_only"))]
    blocked = [_text(h) for h in _list(explain.get("egress_block"))]
    egress: list[str] = []
    if allow_only:
        noun = "host is" if len(allow_only) == 1 else "hosts are"
        egress.append(f"only {len(allow_only)} {noun} reachable ({_host_list(allow_only)})")
    if blocked:
        noun = "host is" if len(blocked) == 1 else "hosts are"
        egress.append(f"{len(blocked)} {noun} always blocked ({_host_list(blocked)})")
    pairs.append(("Egress", "; ".join(egress) or "your organization limits no hosts; the pack's network rules apply"))

    # What the managed gateway allows (sandboxreg.CheckApprovals), as `sandbox
    # policy explain` says: under allow_unblock: false an approval lasts this
    # session only and approve --always is refused (#1200, GAP-0169).
    user_approvals = _text(explain.get("user_approvals"))
    if user_approvals == "none":
        approvals = "you can't approve asks; they are refused"
    elif user_approvals == "session" or explain.get("allow_unblock") is False:
        approvals = "you may approve asks for this session only"
    else:
        approvals = "you may approve asks for a session or for good"
    if explain.get("allow_unblock") is False:
        approvals += "; you can't unblock destinations"
    pairs.append(("Approvals", approvals))

    included = _list(explain.get("mcp_included"))
    mcp_blocked = [_dict(b) for b in _list(explain.get("mcp_blocked"))]
    if included or mcp_blocked:
        by_asset = sum(1 for b in mcp_blocked if _text(b.get("reason")) == "asset_policy")
        by_org = len(mcp_blocked) - by_asset
        mcp = f"{len(included)} of your servers included"
        if by_org:
            mcp += f"; {by_org} blocked by your organization"
        if by_asset:
            mcp += f"; {by_asset} left out by your organization's asset policy"
        pairs.append(("MCP", mcp))

    mode = _text(explain.get("workdir_mode"))
    workspace = ["copy mode" if mode in ("", "copy") else f"{mode} mode"]
    if not explain.get("allow_mount"):
        workspace.append("no mounts")
    if not explain.get("allow_host_ports"):
        workspace.append("no host ports")
    if not explain.get("allow_yolo"):
        workspace.append("skip-permissions off")
    pairs.append(("Workspace", "; ".join(workspace)))

    hooks: list[str] = []
    on_silence, silence_after = _text(explain.get("on_silence")), _text(explain.get("max_silence_after"))
    if on_silence or silence_after:
        who = harnesses or required
        prefix = f"{_and_list(who)}: " if who else ""
        what = "a stop" if on_silence == "stop" else "an alert"
        hooks.append(f"{prefix}{what} after {silence_after or 'a while'} of agent work without hooks")
    if explain.get("process_tree"):
        hooks.append("the process tree is watched")
    if hooks:
        pairs.append(("Hooks", "; ".join(hooks)))
    if cleanup := _text(explain.get("delete_stopped_after")):
        pairs.append(("Cleanup", f"a stopped sandbox is deleted after {cleanup}"))

    digest = _text(explain.get("policy_digest"))
    policy_id = (digest[:19] + "…" if digest.startswith("sha256:") and len(digest) > 19 else digest) or "(none)"
    policy_id += " (yours)"
    if ago := _ago(_time(explain.get("updated_at")), now):
        policy_id += f", updated {ago}"
    contact = _safe(explain.get("request_access"), MAX_REQUEST_ACCESS_BYTES).strip()
    policy_id += f"; access: {contact or 'contact your IT help desk'}"
    pairs.append(("Policy id", policy_id))
    return tuple(pairs)


@dataclass(frozen=True)
class SandboxNotice:
    """A toast the app should raise for a new activity event."""

    level: str
    message: str


@dataclass(frozen=True)
class SandboxPanelAction:
    """What a keypress asked the panel to do.

    ``kind`` is one of: none, refresh, view, detail, unblock, approve, reject,
    undo, review, pull, stop, delete, connect, new_run, wrappers, hint, and for an
    Agent Substrate row substrate_connect, substrate_pull, substrate_delete
    (``sandbox`` then holds the name the launcher takes).
    """

    kind: str = "none"
    sandbox: str = ""
    host: str = ""
    approval_id: str = ""
    always: bool = False
    hint: str = ""

    @property
    def handled(self) -> bool:
        return self.kind != "none"


@dataclass
class SandboxesPanelModel:
    """State and key handling for the Sandboxes panel."""

    status: SandboxStatus = field(default_factory=SandboxStatus)
    rows: tuple[SandboxRow, ...] = ()
    asks: tuple[AskRow, ...] = ()
    feed: deque[ActivityRow] = field(default_factory=lambda: deque(maxlen=FEED_LIMIT))
    view: str = "sandboxes"
    cursors: dict[str, int] = field(default_factory=lambda: dict.fromkeys(SANDBOX_VIEWS, 0))
    detail_open: bool = False
    error: str = ""
    fetched_at: datetime | None = None
    last_seq: int = 0
    # The epoch of the feed last_seq is from, which tells a daemon that
    # started its feed over from one that stayed quiet (resume_point_lost).
    _epoch: str = ""
    stream_state: str = "idle"
    admin: AdminPolicy = field(default_factory=AdminPolicy)
    wrappers: tuple[str, ...] = ()
    harnesses: tuple[str, ...] = ()
    # sandbox.egress.unblocked: the hosts every sandbox may reach.
    saved_unblocks: tuple[str, ...] = ()
    _toasted: dict[tuple[str, str], float] = field(default_factory=dict)
    # Views whose selected item went away in a refresh. The cursor moved to
    # another item the operator did not pick, so the next action key there
    # is refused once.
    _selection_lost: set[str] = field(default_factory=set)
    # The process tree of each sandbox whose detail was opened last
    # (set_processes), as the detail shows it.
    processes: dict[str, tuple[str, ...]] = field(default_factory=dict)
    # The Alerts panel's alerts raised in each sandbox, by severity
    # (set_alert_events): the Alerts cell named only health alerts, so a
    # sandbox whose tool call a rule blocked showed "-" (GAP-0311).
    finding_alerts: dict[str, dict[str, int]] = field(default_factory=dict)
    # The caller's own policy on a managed computer, as the daemon explained
    # it (the ``managed`` object of ``policy/explain``); empty until fetched.
    managed_explain: dict[str, Any] = field(default_factory=dict)
    # time.monotonic() of the last failed read of it (None = none failed).
    managed_explain_failed_at: float | None = None
    # A live change of that policy seen while the panel was open: when, and
    # what changed (the chip).
    policy_changed_at: datetime | None = None
    policy_change_note: str = ""
    # Agent Substrate agents (services.substrate_state.SubstrateRow), listed after
    # the OpenShell sandboxes, and the dim line that stands in for them or
    # says how many more there are.
    substrate_rows: tuple[Any, ...] = ()
    substrate_line: str = ""

    def set_substrate(self, result: Any) -> None:
        """Keep the agents of one ``substrate list`` run (anything with ``rows`` and ``line``)."""
        selection = self._selection()
        self.substrate_rows = tuple(result.rows)
        self.substrate_line = str(result.line)
        self._follow_selection(selection)

    def drop_substrate(self, ref: str) -> None:
        """Forget a deleted agent now; the next list run confirms it."""
        selection = self._selection()
        self.substrate_rows = tuple(row for row in self.substrate_rows if row.ref != ref)
        self._follow_selection(selection)

    def set_processes(self, name: str, payload: Any) -> None:
        """Keep a sandbox's process tree for its detail."""
        self.processes[name] = process_tree_lines(payload)

    # ---- snapshot ---------------------------------------------------------

    def set_snapshot(
        self,
        status: Any,
        sandboxes: Any = None,
        approvals: Any = None,
        *,
        now: datetime | None = None,
    ) -> None:
        """Replace the snapshot with a successful fetch."""
        selection = self._selection()
        previous = self.status.managed
        self.status = decode_status(status)
        self._note_policy_change(previous, self.status.managed, now)
        if sandboxes is not None:
            rows = [row for row in (decode_sandbox(raw) for raw in _list(sandboxes)) if row is not None]
            rows.sort(key=lambda row: (not row.running, row.name))
            self.rows = tuple(rows)
        if approvals is not None:
            asks = [ask for ask in (decode_ask(raw) for raw in _list(approvals)) if ask is not None]
            asks = [ask for ask in asks if ask.status in {"", "pending"}]
            asks.sort(key=lambda ask: (ask.created_at or datetime.min.replace(tzinfo=timezone.utc), ask.id))
            self.asks = tuple(asks)
        self.error = ""
        self.fetched_at = now or datetime.now(timezone.utc)
        self._follow_selection(selection)

    def set_error(self, message: str) -> None:
        """Record a failed refresh; the previous snapshot stays."""
        self.error = message

    def set_alert_events(self, events: Any) -> None:
        """Count the alerts (the Alerts panel's events) raised in each listed sandbox.

        An alert older than the sandbox belongs to an earlier one of the same name.
        """
        created = {row.name: row.created_at for row in self.rows}
        counts: dict[str, dict[str, int]] = {}
        for event in events or ():
            name = getattr(event, "sandbox", "")
            if name not in created:
                continue
            since, at = created[name], getattr(event, "timestamp", None)
            if since is not None and isinstance(at, datetime) and (at if at.tzinfo else at.replace(tzinfo=timezone.utc)) < since:
                continue
            severity = (getattr(event, "severity", "") or "INFO").upper()
            by_severity = counts.setdefault(name, {})
            by_severity[severity] = by_severity.get(severity, 0) + 1
        self.finding_alerts = counts

    def alerts_cell(self, row: SandboxRow, *, short: bool = False) -> str:
        """The Alerts cell: the row's health alerts, then how many alerts it raised."""
        health = row.badge(short=short)
        count = sum(self.finding_alerts.get(row.name, {}).values())
        if not count:
            return health
        raised = "1 alert" if count == 1 else f"{count} alerts"
        return raised if health == "-" else f"{health}, {raised}"

    def alerts_text(self, row: SandboxRow) -> str:
        """The detail's Alerts line, or "" when the sandbox raised none."""
        by_severity = self.finding_alerts.get(row.name, {})
        if not by_severity:
            return ""
        order = ("CRITICAL", "HIGH", "MEDIUM", "LOW")
        ranked = sorted(by_severity.items(), key=lambda item: (order.index(item[0]) if item[0] in order else len(order), item[0]))
        counts = ", ".join(f"{n} {severity}" for severity, n in ranked)
        return f"{sum(by_severity.values())} ({counts}): Alerts (2), then / {row.name}, lists them; or run defenseclaw alerts"

    # ---- the caller's own policy (managed computers) ------------------------

    def _note_policy_change(self, before: ManagedPolicy | None, after: ManagedPolicy | None, now: datetime | None) -> None:
        """Remember a policy that changed under the open panel (a regroup, an update).

        The first sight of a policy is no change; neither is a digest that
        comes and goes with the daemon.
        """
        if before is None or after is None or not before.effective_digest or not after.effective_digest:
            return
        if before.effective_digest == after.effective_digest:
            return
        self.policy_changed_at = now or datetime.now(timezone.utc)
        if before.profile != after.profile:
            self.policy_change_note = f"{before.profile or 'organization floor'} → {after.profile or 'organization floor'}"
        else:
            self.policy_change_note = "updated"

    def policy_chip(self, now: datetime | None = None) -> str:
        """The chip for a live policy change, or "" once it is old."""
        if self.policy_changed_at is None or self.status.managed is None:
            return ""
        age = ((now or datetime.now(timezone.utc)) - self.policy_changed_at).total_seconds()
        if age > POLICY_CHIP_SECONDS:
            return ""
        return f"policy changed: {self.policy_change_note}"

    @property
    def managed(self) -> bool:
        return self.status.managed is not None

    def managed_explain_stale(self) -> bool:
        """Whether the cached explain is not of the policy the status reports."""
        current = self.status.managed
        if current is None:
            return False
        return _text(self.managed_explain.get("policy_digest")) != current.effective_digest

    def managed_explain_due(self, now: float | None = None) -> bool:
        """Whether the panel should ask the daemon for the policy now.

        The cached explain is stale and the last attempt, if it failed, was
        long enough ago (MANAGED_EXPLAIN_RETRY_SECONDS): a daemon that does
        not answer is not asked on every 2 s refresh.
        """
        if not self.managed_explain_stale():
            return False
        if self.managed_explain_failed_at is None:
            return True
        return (now if now is not None else time.monotonic()) - self.managed_explain_failed_at >= MANAGED_EXPLAIN_RETRY_SECONDS

    def note_managed_explain_failed(self, now: float | None = None) -> None:
        """Remember that the policy could not be read, to back off before the next try."""
        self.managed_explain_failed_at = now if now is not None else time.monotonic()

    def set_managed_explain(self, payload: Any) -> bool:
        """Keep the managed part of a ``policy/explain`` answer and the switches in it.

        Only an answer with a ``managed`` object is the user's policy: an
        older daemon's plain explain (OpenShell settings, no ``managed`` key)
        is not rendered as one. Returns whether the answer was kept.
        """
        item = _dict(payload)
        managed = _dict(item.get("managed")) if "managed" in item else {}
        if not managed:
            self.note_managed_explain_failed()
            return False
        self.managed_explain = managed
        self.managed_explain_failed_at = None
        self.admin = admin_policy_from_explain(managed)
        return True

    def policy_line(self, now: datetime | None = None) -> str:
        """The panel's one Policy line on a managed computer, or ""."""
        current = self.status.managed
        if current is None:
            return ""
        name = current.profile or "your organization's policy"
        if current.provisional:
            name += " (provisional: your directory couldn't be reached)"
        parts = [f"Your policy: {name}"]
        ago = _ago(current.updated_at, now)
        if ago:
            parts.append(f"updated {ago}")
        chip = self.policy_chip(now)
        if chip:
            parts.append(f"● {chip}")
        parts.append("e explains")
        return " · ".join(parts)

    def policy_pairs(self, now: datetime | None = None) -> tuple[tuple[str, str], ...]:
        """The user's own policy as label/value pairs (``e``), or ()."""
        return managed_policy_pairs(self.managed_explain, now)

    def set_config(self, cfg: object | None) -> None:
        if not self.managed_explain:
            self.admin = admin_policy_from_config(cfg)
        openshell = getattr(cfg, "sandbox", None)
        self.wrappers = tuple(str(w) for w in (getattr(openshell, "wrappers", None) or ()) if str(w).strip())
        self.harnesses = tuple(str(h) for h in (getattr(openshell, "harnesses", None) or ()) if str(h).strip())
        egress = getattr(openshell, "egress", None)
        self.saved_unblocks = tuple(
            str(h) for h in (getattr(egress, "unblocked", None) or ()) if isinstance(h, str) and h.strip()
        )

    # ---- activity ---------------------------------------------------------

    def add_events(
        self,
        events: Any,
        *,
        toast: bool = True,
        now: float | None = None,
        live: bool = False,
    ) -> list[SandboxNotice]:
        """Append events and return the toasts to raise.

        Buffered reads skip events at or below the resume point. ``live``
        events come from a stream opened after ``last_seq``, so each one is
        new: a sequence number below the resume point means the daemon
        restarted (its counter starts over), and the resume point follows it.
        """
        notices: list[SandboxNotice] = []
        selection = self._selection()
        for raw in _list(events):
            row = decode_activity(raw)
            if row is None:
                continue
            if row.kind != "dropped":
                # A "dropped" marker shares its sequence number with the event
                # after it, so it never advances the resume point.
                if live:
                    self.last_seq = row.seq or self.last_seq
                elif row.seq and row.seq <= self.last_seq:
                    continue
                else:
                    self.last_seq = max(self.last_seq, row.seq)
                if row.seq and row.seq == self.last_seq:
                    self._epoch = row.epoch
            if row.kind == "egress.unblocked" and row.host:
                # Scope "always" lifts the host in every sandbox.
                self.mark_unblocked(row.sandbox, row.host, always=row.reason == "always")
            if row.kind == "approval.resolved" and row.host and _approved(row):
                # OpenShell now allows the host: its earlier blocks in that
                # sandbox are resolved.
                self.mark_unblocked(row.sandbox, row.host, lifted_by="approved")
            self.feed.append(row)
            if toast:
                notice = self._notice_for(row, now=now)
                if notice is not None:
                    notices.append(notice)
            if row.kind in {"approval.requested", "approval.resolved"}:
                self._apply_ask_event(row)
        self._follow_selection(selection)
        return notices

    def resume_point_lost(self, events: Any) -> bool:
        """Whether the daemon's feed started over, from a read of the events after ``last_seq - 1``.

        Every event names the feed (its epoch), and a daemon that restarted
        numbers its events from one again in a new feed, so resuming after
        ``last_seq`` would skip its first events. An answer from another
        feed is a new one, and so is an empty answer: the feed keeps the
        event ``last_seq`` names until newer events push it out.
        """
        if self.last_seq <= 0:
            return False
        rows = [row for row in (decode_activity(raw) for raw in _list(events)) if row and row.kind != "dropped"]
        if not rows:
            return True
        return rows[0].epoch != self._epoch

    def reset_resume_point(self) -> None:
        """Read the daemon's feed from its start again (after resume_point_lost)."""
        self.last_seq = 0
        self._epoch = ""

    def mark_unblocked(self, sandbox: str, host: str, *, always: bool = False, lifted_by: str = "unblocked") -> None:
        """Mark the feed's earlier blocks of ``host`` as lifted.

        ``always`` covers every sandbox; otherwise only ``sandbox``'s blocks.
        A later block of the same host (say, on another port) arrives as a
        new event and is unblockable again. ``lifted_by`` is what the feed
        row says instead of "u unblocks" (unblocked, approved).
        """
        if not host:
            return
        changed = False
        rows: list[ActivityRow] = []
        for row in self.feed:
            if (
                row.blocked_destination
                and not row.unblocked
                and (always or row.sandbox == sandbox)
                and host_matches(host, row.host)
            ):
                row = replace(row, unblocked=True, unblockable=False, lifted_by=lifted_by)
                changed = True
            rows.append(row)
        if changed:
            self.feed = deque(rows, maxlen=FEED_LIMIT)

    def _apply_ask_event(self, row: ActivityRow) -> None:
        if row.kind == "approval.resolved" and row.approval_id:
            self.asks = tuple(ask for ask in self.asks if ask.id != row.approval_id)

    def remove_ask(self, ask_id: str) -> None:
        """Drop an ask the operator just decided; the cursor stays on the ask it was on."""
        selection = self._selection()
        self.asks = tuple(ask for ask in self.asks if ask.id != ask_id)
        if selection.get("asks") == ask_id:
            # The operator's own decision took it away: nothing to warn about.
            del selection["asks"]
        self._follow_selection(selection)

    def _notice_for(self, row: ActivityRow, *, now: float | None) -> SandboxNotice | None:
        clock = time.monotonic() if now is None else now
        if row.kind == "egress.blocked" and row.host and row.unblockable:
            key = (row.sandbox, row.host)
            last = self._toasted.get(key)
            if last is not None and clock - last < TOAST_DEDUPE_SECONDS:
                return None
            self._toasted[key] = clock
            why = f" ({row.why})" if row.why else ""
            where = f" in {row.sandbox}" if row.sandbox else ""
            # An unblockable block holds the host on every port: the port of
            # the first request would say it stops there.
            return SandboxNotice("warn", f"✗ {row.host} blocked{where}{why}. Sandboxes panel (7): u to unblock")
        if row.kind == "approval.requested":
            where = f"{row.sandbox}: " if row.sandbox else ""
            return SandboxNotice("warn", f"? {where}{row.summary}. Sandboxes panel (7): press a to review")
        if row.kind == "finding" and row.reason == "hooks_unreachable":
            return SandboxNotice("error", f"{row.sandbox}: {row.summary}")
        if row.kind == "finding" and row.reason == "hooks_restored":
            return SandboxNotice("success", f"{row.sandbox}: {row.summary}")
        if row.kind == "finding" and row.reason == "nested_repo":
            return SandboxNotice("warn", f"⚠ {row.sandbox}: {row.summary}")
        if row.kind == "finding" and row.reason == "hook_tamper":
            return SandboxNotice("error", f"⚠ {row.sandbox}: {row.summary}. Sandboxes panel (7): Enter for details")
        return None

    # ---- navigation -------------------------------------------------------

    def _view_len(self, view: str) -> int:
        if view == "sandboxes":
            return len(self.rows) + len(self.substrate_rows)
        if view == "activity":
            return len(self.feed)
        return len(self.asks)

    def _clamp(self) -> None:
        for view in SANDBOX_VIEWS:
            size = self._view_len(view)
            self.cursors[view] = max(0, min(self.cursors.get(view, 0), max(0, size - 1)))

    def _item_keys(self, view: str) -> list[Any]:
        """Each row's identity, in display order: sandbox name, ask id, event key."""
        if view == "sandboxes":
            return [row.name for row in self.rows] + [("substrate", row.ref) for row in self.substrate_rows]
        if view == "asks":
            return [ask.id for ask in self.asks]
        return [row.key for row in self.feed_rows()]

    def _selection(self) -> dict[str, Any]:
        """The item each view's cursor is on (views with no rows are left out)."""
        out: dict[str, Any] = {}
        for view in SANDBOX_VIEWS:
            keys = self._item_keys(view)
            index = self.cursors.get(view, 0)
            if 0 <= index < len(keys):
                out[view] = keys[index]
        return out

    def _follow_selection(self, before: dict[str, Any]) -> None:
        """Keep each cursor on the item it was on before rows changed.

        Rows come and go (the poll replaces the lists, the feed shows the
        newest event first), so an index alone would point at another item
        after a refresh. When the item itself is gone, the view is marked so
        its next action key is refused rather than applied to a neighbour.
        A view left empty has no neighbour: a row that comes later is the one
        on screen under the cursor, as in a view just opened (GAP-0328).
        """
        for view, key in before.items():
            keys = self._item_keys(view)
            if key in keys:
                self.cursors[view] = keys.index(key)
            elif keys:
                self._selection_lost.add(view)
            else:
                self._selection_lost.discard(view)
        self._clamp()

    def shown(self) -> None:
        """The panel came into view: the rows under the cursors are what the user sees now (GAP-0328)."""
        self._selection_lost.clear()

    def _take_lost_selection(self) -> str:
        """The refusal for an action key whose selected item went away, once."""
        if self.view not in self._selection_lost:
            return ""
        self._selection_lost.discard(self.view)
        # The cursor's row, not a choice the user made: it may never have
        # moved (GAP-0261).
        gone = {
            "sandboxes": "The sandbox the cursor was on is gone",
            "asks": "The ask the cursor was on is no longer waiting",
            "activity": "The event the cursor was on has left the feed",
        }[self.view]
        return f"{gone}; nothing was done. Select one, then press the key again."

    @property
    def cursor(self) -> int:
        return self.cursors.get(self.view, 0)

    @cursor.setter
    def cursor(self, value: int) -> None:
        self.cursors[self.view] = max(0, min(int(value), max(0, self._view_len(self.view) - 1)))
        # The operator picked the row: it is the selection now.
        self._selection_lost.discard(self.view)

    def feed_rows(self) -> tuple[ActivityRow, ...]:
        """The feed, newest first."""
        return tuple(reversed(self.feed))

    def selected_sandbox(self) -> SandboxRow | None:
        if self.view == "sandboxes":
            if 0 <= self.cursor < len(self.rows):
                return self.rows[self.cursor]
            return None
        name = ""
        if self.view == "activity":
            event = self.selected_event()
            name = event.sandbox if event else ""
        elif self.view == "asks":
            ask = self.selected_ask()
            name = ask.sandbox if ask else ""
        return next((row for row in self.rows if row.name == name), None)

    def selected_substrate(self) -> Any | None:
        """The Agent Substrate agent under the cursor of the Sandboxes view, or None."""
        if self.view != "sandboxes":
            return None
        index = self.cursor - len(self.rows)
        if 0 <= index < len(self.substrate_rows):
            return self.substrate_rows[index]
        return None

    def selected_event(self) -> ActivityRow | None:
        rows = self.feed_rows()
        if self.view == "activity" and 0 <= self.cursor < len(rows):
            return rows[self.cursor]
        return None

    def selected_ask(self) -> AskRow | None:
        if self.view == "asks" and 0 <= self.cursor < len(self.asks):
            return self.asks[self.cursor]
        return None

    def live_mount_holder(self, folder: str) -> SandboxRow | None:
        """The sandbox that mounts ``folder`` (or a folder inside or around it) live, stopped or not.

        A folder takes one live mount (two would each undo the other's
        work), so the daemon refuses a second (sandboxcli.liveMountHolder).
        """
        if not folder:
            return None
        target = os.path.realpath(os.path.expanduser(folder))
        for row in sorted(self.rows, key=lambda row: row.name):
            if row.workdir_mode != "mount" or not row.project or row.phase == "deleted":
                continue
            if _paths_overlap(target, os.path.realpath(row.project)):
                return row
        return None

    def _sandbox_exists(self, name: str) -> bool:
        # Before the first list read nothing is known to be gone.
        return not name or not self.status.loaded or any(row.name == name for row in self.rows)

    def current_blocks(self, sandbox: str = "") -> tuple[ActivityRow, ...]:
        """Blocked destinations still in force, newest first.

        Blocks an unblock lifted, and blocks of sandboxes that no longer
        exist, are history only.
        """
        return tuple(
            row
            for row in reversed(self.feed)
            if row.blocked_destination
            and not row.unblocked
            and (not sandbox or row.sandbox == sandbox)
            and self._sandbox_exists(row.sandbox)
        )

    def latest_unblockable(self, sandbox: str = "") -> ActivityRow | None:
        return next((row for row in self.current_blocks(sandbox) if row.unblockable), None)

    def block_explanation(self, sandbox: str, host: str) -> str:
        """Why the newest block of ``host`` (in ``sandbox``, when named) happened, for the unblock dialog."""
        row = next(
            (row for row in self.current_blocks(sandbox) if host_matches(host, row.host) and row.explanation),
            None,
        )
        return row.explanation if row is not None else ""

    def _unblock_scope(self) -> tuple[bool, str]:
        """(scoped, sandbox): the sandbox ``u`` is limited to, when one is selected."""
        if self.view == "sandboxes":
            row = self.selected_sandbox()
            return (row is not None, row.name if row is not None else "")
        if self.view == "asks":
            ask = self.selected_ask()
            return (ask is not None and bool(ask.sandbox), ask.sandbox if ask is not None else "")
        return (False, "")

    def unblock_target(self) -> ActivityRow | None:
        """The blocked destination ``u`` acts on.

        In Activity, the selected feed row when it is a blocked destination.
        Elsewhere, the newest unblockable block of the selected sandbox (the
        ask's sandbox in Asks); never another sandbox's block. With no
        sandbox selected, the newest unblockable block.
        """
        if self.view == "activity":
            event = self.selected_event()
            return event if event is not None and event.blocked_destination else None
        scoped, sandbox = self._unblock_scope()
        if scoped:
            return self.latest_unblockable(sandbox)
        return self.latest_unblockable()

    # ---- keys -------------------------------------------------------------

    def handle_key(self, key: str) -> SandboxPanelAction:
        if self.detail_open:
            if key in {"escape", "enter", "q"}:
                self.detail_open = False
                return SandboxPanelAction("detail")
            return SandboxPanelAction()
        if key in {"down", "j"}:
            self.cursor = self.cursor + 1
            return SandboxPanelAction("move")
        if key in {"up", "k"}:
            self.cursor = self.cursor - 1
            return SandboxPanelAction("move")
        if key == "t":
            index = SANDBOX_VIEWS.index(self.view)
            self.view = SANDBOX_VIEWS[(index + 1) % len(SANDBOX_VIEWS)]
            # The row under the cursor of the view just opened is what the
            # user sees: one that went away while the view was hidden is no
            # selection of theirs (GAP-0328).
            self._selection_lost.discard(self.view)
            return SandboxPanelAction("view")
        if key == "enter":
            agent = self.selected_substrate()
            if agent is not None:
                # No detail window for an agent: the line names it and its keys.
                return SandboxPanelAction("hint", hint=f"{agent.detail_line()} (c connect, P pull, d delete)")
            if self._view_len(self.view):
                self.detail_open = True
                # The detail names its item: that is the selection now.
                self._selection_lost.discard(self.view)
                return SandboxPanelAction("detail")
            return SandboxPanelAction()
        if key in _SELECTION_KEYS or (key in {"a", "A", "x"} and self.view == "asks"):
            lost = self._take_lost_selection()
            if lost:
                return SandboxPanelAction("hint", hint=lost)
        if key == "u":
            return self._unblock_action()
        if key in {"a", "A"} or (key == "x" and self.view == "asks"):
            return self._ask_action(key)
        if key == "r":
            # Refresh in every view, as in every other panel; x rejects an ask.
            return SandboxPanelAction("refresh")
        if key == "n":
            return SandboxPanelAction("new_run")
        if key == "e":
            if not self.managed:
                return SandboxPanelAction(
                    "hint", hint="Your organization manages sandbox policy on managed computers; see: defenseclaw sandbox policy explain"
                )
            return SandboxPanelAction("explain")
        if key == "w":
            return SandboxPanelAction("wrappers")
        if key in {"U", "R", "P", "s", "d", "c"}:
            return self._sandbox_action(key)
        return SandboxPanelAction()

    def _unblock_action(self) -> SandboxPanelAction:
        # openshell.admin.allow_unblock: false makes the daemon report every
        # block as not unblockable, so say why before looking at the flag.
        if self.admin.unblock_refused and self.current_blocks():
            return SandboxPanelAction("hint", hint=f"Unblocking is {ADMIN_MESSAGE}; {ADMIN_UNBLOCK_NEXT}.")
        if self.view == "activity":
            event = self.selected_event()
            if event is not None and event.kind in {"tool.blocked", "tool.asked"}:
                return SandboxPanelAction("hint", hint=TOOL_BLOCK_HINT)
            if event is None or not event.blocked_destination:
                return SandboxPanelAction("hint", hint="Select a blocked destination (✗) to unblock it.")
            if event.unblocked:
                where = f" for {event.sandbox}" if event.sandbox else ""
                return SandboxPanelAction("hint", hint=f"{event.host} is already unblocked{where}.")
            if not self._sandbox_exists(event.sandbox):
                return SandboxPanelAction("hint", hint=f"{event.sandbox} no longer exists.")
        target = self.unblock_target()
        if target is None:
            scoped, sandbox = self._unblock_scope()
            other = self.latest_unblockable() if scoped else None
            if other is not None and other.sandbox != sandbox:
                return SandboxPanelAction(
                    "hint",
                    hint=f"No blocked destination in {sandbox}. {other.host} was blocked in {other.sandbox}: "
                    "select that sandbox, or press t for Activity.",
                )
            if scoped:
                return SandboxPanelAction("hint", hint=f"No blocked destination in {sandbox} to unblock.")
            return SandboxPanelAction("hint", hint="No blocked destination to unblock.")
        if not target.unblockable:
            return SandboxPanelAction(
                "hint",
                hint=f"{target.host} cannot be unblocked here "
                "(private networks, metadata and your organization's blocks stay closed).",
            )
        return SandboxPanelAction("unblock", sandbox=target.sandbox, host=target.host)

    def _ask_action(self, key: str) -> SandboxPanelAction:
        ask = self.selected_ask()
        if ask is None:
            if not self.asks:
                return SandboxPanelAction("hint", hint="No asks are waiting.")
            self.view = "asks"
            self.cursor = 0
            return SandboxPanelAction(
                "view", hint="Review the ask, then press a to approve, A to always approve, x to reject."
            )
        if key == "x":
            return SandboxPanelAction("reject", sandbox=ask.sandbox, approval_id=ask.id)
        if key == "A" and self.admin.unblock_refused:
            return SandboxPanelAction("hint", hint=f"Always-approve is {ADMIN_MESSAGE}; press a to approve once.")
        if key == "A" and ask.always_refusal:
            return SandboxPanelAction(
                "hint", hint=f"No always for {ask.destination}: {ask.always_refusal}; press a to approve once."
            )
        return SandboxPanelAction("approve", sandbox=ask.sandbox, approval_id=ask.id, always=key == "A")

    def always_offered(self) -> bool:
        """Whether the selected ask may be approved for every sandbox (A)."""
        ask = self.selected_ask()
        return ask is not None and not ask.always_refusal and not self.admin.unblock_refused

    def unblock_offered(self) -> bool:
        """Whether ``u`` lifts the selected Activity row (a blocked destination still in force)."""
        event = self.selected_event()
        return (
            event is not None
            and event.blocked_destination
            and event.unblockable
            and not event.unblocked
            and not self.admin.unblock_refused
            and self._sandbox_exists(event.sandbox)
        )

    def saved_unblock_ignored(self, row: ActivityRow) -> bool:
        """A block of a host sandbox.egress.unblocked lists, while the organization turns unblocks off."""
        return (
            self.admin.unblock_refused
            and row.blocked_destination
            and any(host_matches(pattern, row.host) for pattern in self.saved_unblocks)
        )

    def _substrate_action(self, key: str, agent: Any) -> SandboxPanelAction:
        kind = {"c": "substrate_connect", "P": "substrate_pull", "d": "substrate_delete"}.get(key)
        if kind is None:
            return SandboxPanelAction(
                "hint", hint=f"{agent.ref} runs on Agent Substrate: c connects, P pulls its work, d deletes it."
            )
        return SandboxPanelAction(kind, sandbox=agent.ref)

    def _sandbox_action(self, key: str) -> SandboxPanelAction:
        agent = self.selected_substrate()
        if agent is not None:
            return self._substrate_action(key, agent)
        row = self.selected_sandbox()
        if row is None:
            return SandboxPanelAction("hint", hint="Select a sandbox first (t switches to the Sandboxes view).")
        kind = {"U": "undo", "R": "review", "P": "pull", "s": "stop", "d": "delete", "c": "connect"}[key]
        if kind == "review" and row.copy_mode:
            return SandboxPanelAction(
                "hint",
                hint=f"{row.name} works on a copy; choose Apply or Branch in P to bring its work back "
                f"(defenseclaw sandbox pull {row.name} --apply or --branch).",
            )
        if kind == "pull" and not row.copy_mode:
            # sandboxcli.Pull refuses a mounted project the same way.
            return SandboxPanelAction(
                "hint", hint=f"{row.name} works on your folder directly; R reviews its changes and U undoes them."
            )
        # A copy's undo reverts its last `pull --apply` (the command line says
        # when there is none), so it needs no snapshot.
        if kind == "undo" and not row.copy_mode and not row.undo_available:
            return SandboxPanelAction("hint", hint=f"{row.name} has no snapshot to undo to.")
        if kind == "stop" and not row.running:
            return SandboxPanelAction("hint", hint=f"{row.name} is not running.")
        return SandboxPanelAction(kind, sandbox=row.name)

    # ---- rendering --------------------------------------------------------

    def state(self) -> str:
        """off, unavailable, unreachable, waiting or ready."""
        if not self.status.loaded:
            return "unreachable" if self.error else "waiting"
        if not self.status.enabled:
            return "off"
        if not self.status.available or self._account_denied():
            # A profile that refuses the account closes sandboxes whatever
            # the daemon's OpenShell can do (Go Status.ManagedOff).
            return "unavailable"
        return "ready"

    def _account_denied(self) -> bool:
        managed = self.status.managed
        return managed is not None and managed.account_denied

    def managed_off_text(self) -> str:
        """Why sandboxes are off or unavailable on a managed computer (no setup advice, no other account's details)."""
        current = self.status.managed
        if current is None:
            return ""
        # The order of Go Status.ManagedOff: the organization's switch, the
        # account's profile, the install, then another account's gateway.
        if current.account_denied and current.unavailable.strip().rstrip(".") != ORGANIZATION_OFF_REASON:
            text = ACCOUNT_NOT_ALLOWED_REASON[:1].upper() + ACCOUNT_NOT_ALLOWED_REASON[1:]
        elif current.unavailable:
            text = f"Sandboxes aren't available on this computer: {current.unavailable}"
        elif self.status.gateway_elsewhere:
            text = "Sandboxes aren't available for your account right now: another account is using them"
        else:
            text = "Sandboxes are off on this computer; your organization manages this setting"
        if current.unavailable.strip().rstrip(".") == SETUP_CHANGING_NOTICE:
            # A notice that clears by itself: retry, no exception to ask IT for (GAP-0187).
            return f"{text.rstrip('.')}."
        contact = current.request_access.strip()
        return f"{text}. " + (f"Need an exception? Contact {contact}" if contact else "Need an exception? Please contact your IT help desk.")

    def off_hint(self) -> str:
        """What an action that needs sandboxes says while they are off."""
        if self.status.managed is not None:
            return self.managed_off_text()
        if self.status.gateway_elsewhere:
            return (
                "Sandboxes are off for this account: another account runs this machine's OpenShell gateway; "
                "see: defenseclaw sandbox doctor"
            )
        return "Sandboxes are off; run the Sandbox wizard (0 Setup) first"

    def headline(self, max_width: int = 0) -> str:
        """The status line; ``max_width`` drops the gateway name first when short of room."""
        state = self.state()
        if state == "waiting":
            return "Loading sandboxes from the DefenseClaw daemon..."
        if state == "unreachable":
            return f"The DefenseClaw daemon is not answering: {self.error}"
        if state in {"off", "unavailable"} and self.status.managed is not None and (
            state == "off" or self.status.managed.unavailable or self.status.gateway_elsewhere or self._account_denied()
        ):
            return self.managed_off_text()
        if state == "off":
            if self.status.gateway_elsewhere:
                # Setup would stop at the other account's gateway (GAP-0307).
                return (
                    "Sandboxes are off for this account: another account runs this machine's OpenShell gateway. "
                    "Run sandboxes from that account, or have it hand the gateway over; see: defenseclaw sandbox doctor"
                )
            return "Sandboxes are off. Set them up in Setup (0) → Sandboxes (OpenShell), or run: defenseclaw sandbox setup"
        if state == "unavailable":
            reason = self.status.reason or "the daemon is not connected to OpenShell"
            return f"Sandboxes are unavailable: {reason}. Check: defenseclaw sandbox doctor"
        parts = [f"{self.status.running} running", f"{self.status.sandboxes} total"]
        if self.asks:
            parts.append(f"{len(self.asks)} ask(s) waiting")
        line = " · ".join(parts)
        if self.status.gateway:
            full = f"{line} · {self.status.gateway}"
            if not max_width or len(full) <= max_width:
                return full
            # Short of room, a gateway whose driver mounts no host folders
            # still says which it is: every run on it works on a copy.
            if self.status.copy_only_note:
                short = f"{line} · {compute_driver(self.status.driver).label} gateway"
                if len(short) <= max_width:
                    return short
        return line

    def stale_note(self, now: datetime | None = None) -> str:
        if not self.error or not self.status.loaded:
            return ""
        age = ""
        if self.fetched_at is not None:
            seconds = int(((now or datetime.now(timezone.utc)) - self.fetched_at).total_seconds())
            age = f" (last update {format_duration(seconds)} ago)"
        return f"Showing the last good snapshot{age}: {self.error}"

    def admin_line(self) -> str:
        if self.status.managed is not None:
            # The daemon's answer for this account, never the local file.
            return self.policy_line()
        if not self.status.admin_configured:
            return ""
        return f"Organization policy: {self.status.admin_detail or self.status.admin_authority}"

    def keys_line(self) -> str:
        """The hint bar's keys for the view and the selected row."""
        policy = self.managed
        if self.view == "activity":
            return sandbox_keys_hint(self.view, unblock=self.unblock_offered())
        if self.view == "asks":
            return sandbox_keys_hint(self.view, always=self.selected_ask() is None or self.always_offered())
        selected = self.selected_sandbox()
        return sandbox_keys_hint(
            self.view,
            has_rows=bool(self.rows) or bool(self.substrate_rows),
            copy=selected is not None and selected.copy_mode,
            policy=policy,
            substrate=self.selected_substrate() is not None,
        )

    def data_table_columns(self, compact: bool = False) -> tuple[str, ...]:
        """``compact`` (a narrow terminal) leaves out what the Enter detail shows."""
        if self.view == "activity":
            return ("Time", "Sandbox", "", "Event")
        if self.view == "asks":
            if compact:
                return ("Sandbox", "Destination", "Binary", "Risk", "Reason")
            return ("Sandbox", "Kind", "Destination", "Binary", "Risk", "Reason")
        if self.runtime_column:
            if compact:
                return ("Name", "Runtime", "Phase", "Harness", "Blocked", "Alerts")
            return (
                "Name", "Runtime", "Phase", "Harness", "Pack/Profile", "Mode", "Up",
                "Sites", "Blocked", "Tool calls", "Alerts",
            )  # fmt: skip
        if compact:
            return ("Name", "Phase", "Harness", "Sites", "Blocked", "Tool calls", "Alerts")
        return ("Name", "Phase", "Harness", "Pack/Profile", "Mode", "Up", "Sites", "Blocked", "Tool calls", "Alerts")

    def _feed_suffix(self, row: ActivityRow) -> str:
        if row.unblocked:
            return f"  ({row.lifted_by or 'unblocked'})"
        if self.saved_unblock_ignored(row):
            return f"  ({ADMIN_UNBLOCK_IGNORED})"
        return "  (u unblocks)" if row.unblockable else ""

    def data_table_rows(self, compact: bool = False, width: int = 0) -> tuple[tuple[str, ...], ...]:
        """``width`` (cells the table may use, 0 = unknown) cuts the Sandboxes view's Alerts cells to fit."""
        if self.view == "activity":
            return tuple(
                (row.time_text, row.sandbox or "-", row.glyph, row.summary + self._feed_suffix(row))
                for row in self.feed_rows()
            )
        if self.view == "asks":
            if compact:
                # The destination names the host, so the reason keeps only what it adds.
                return tuple(
                    (
                        ask.sandbox,
                        ask.destination,
                        ask.binary_name or "-",
                        "risky" if ask.risky else "-",
                        ask.short_reason or "-",
                    )
                    for ask in self.asks
                )
            return tuple(
                (
                    ask.sandbox,
                    ask.kind_label,
                    ask.destination,
                    ask.binary or "-",
                    "risky" if ask.risky else "-",
                    ask.reason or "-",
                )
                for ask in self.asks
            )
        if compact:
            rows = tuple(
                (
                    row.name,
                    row.phase or "-",
                    harness_command(row.harness) if row.harness in HARNESSES else row.harness_label,
                    str(row.destinations),
                    str(row.blocked),
                    _tool_calls_text(row),
                    self.alerts_cell(row, short=True),
                )
                for row in self.rows
            )
        else:
            rows = tuple(
                (
                    row.name,
                    row.phase or "-",
                    row.harness_label,
                    row.policy_label,
                    row.workdir_mode or "-",
                    row.uptime_text,
                    str(row.destinations),
                    str(row.blocked),
                    _tool_calls_text(row),
                    self.alerts_cell(row),
                )
                for row in self.rows
            )
        if self.runtime_column:
            rows = self._with_runtime(rows, compact)
        return _fit_last_cell(self.data_table_columns(compact), rows, width)

    @property
    def runtime_column(self) -> bool:
        """Whether the table has a Runtime column: with Agent Substrate agents, or more than one backend set up."""
        return bool(self.substrate_rows) or len(self.status.backends) > 1

    def _with_runtime(self, rows: tuple[tuple[str, ...], ...], compact: bool) -> tuple[tuple[str, ...], ...]:
        """Sandbox rows with their Runtime cell (the backend), then one row per Agent Substrate agent."""
        out: list[tuple[str, ...]] = []
        for row, sandbox in zip(rows, self.rows, strict=True):
            # Compact rows leave out Sites and Tool calls (the Enter
            # detail shows them) to make room for Runtime at 80 columns.
            cells = (row[0], sandbox.backend or RUNTIME_OPENSHELL, *row[1:])
            if compact:
                cells = (*cells[:4], cells[5], cells[7])
            out.append(cells)
        for agent in self.substrate_rows:
            if compact:
                out.append((agent.ref, RUNTIME_SUBSTRATE, agent.state or "-", agent.connector or "-", "-", "-"))
            else:
                out.append(
                    (
                        agent.ref, RUNTIME_SUBSTRATE, agent.state or "-", agent.connector or "-",
                        agent.profile or "-", "-", agent.age_text(), "-", "-", "-", "-",
                    )  # fmt: skip
                )
        return tuple(out)

    def empty_state(self) -> str:
        if self.view == "activity":
            return "No activity yet. Destinations, blocks, tool blocks and findings appear here as they happen."
        if self.view == "asks":
            return NO_ASKS_TEXT
        state = self.state()
        if state == "ready":
            return "No sandboxes yet. Press n to start one, or run: cd <project> && defenseclaw sandbox run claude"
        if state == "unreachable":
            return "Start the gateway (: then defenseclaw-gateway start), or find out why with: defenseclaw doctor"
        return ""

    def recent_blocks(self, limit: int = 3) -> tuple[ActivityRow, ...]:
        return self.current_blocks()[:limit]

    def block_notice(self, now: datetime | None = None) -> tuple[str, str, str]:
        """(block, where, note) for the header's one blocked-destination line.

        The newest block still in force from the last BLOCK_BANNER_SECONDS,
        the sandbox it happened in, and whether ``u`` lifts it from here and
        how many more there are. A block an unblock or an approved ask
        resolved, or an old one, is left to Activity. The panel shortens
        ``block`` first when the line is too long.
        """
        clock = now or datetime.now(timezone.utc)
        blocks = tuple(
            block
            for block in self.current_blocks()
            if block.time is None or (clock - block.time).total_seconds() <= BLOCK_BANNER_SECONDS
        )
        if not blocks:
            return "", "", ""
        row = blocks[0]
        where = f" in {row.sandbox}" if row.sandbox else ""
        notes: list[str] = []
        target = self.unblock_target()
        if self.saved_unblock_ignored(row):
            notes.append(ADMIN_UNBLOCK_IGNORED)
        elif self.admin.unblock_refused:
            notes.append(f"unblocking is {ADMIN_MESSAGE}")
        elif target is row:
            notes.append("u unblocks")
        elif row.unblockable and row.sandbox:
            notes.append("select it, then u")
        distinct = {(block.sandbox, block.host) for block in blocks} - {(row.sandbox, row.host)}
        if distinct:
            notes.append(f"{len(distinct)} more in Activity (t)")
        return f"✗ {row.summary}", where, " · ".join(notes)

    def alert_notice(self) -> tuple[str, str]:
        """(alert, note) for the header's one alert line; the rest are in Enter's detail."""
        pairs = [(row, alert) for row in self.rows for alert in row.alerts]
        if not pairs:
            return "", ""
        # Hooks that cannot reach DefenseClaw block every tool call: say that
        # first, then a tool that ran without a verdict (hook tamper).
        urgent = next((pair for pair in pairs if HOOKS_UNREACHABLE_WARNING in pair[1]), None) or next(
            (pair for pair in pairs if pair[1].startswith("hook tamper:")), None
        )
        row, alert = urgent or pairs[0]
        more = len(pairs) - 1
        note = f"+{more} more · Enter" if more else "Enter for details"
        return f"⚠ {row.name}: {alert}", note

    def detail_pairs(self, destinations: Any = None, *, run: str = "") -> tuple[str, tuple[tuple[str, str], ...]]:
        """Title and label/value pairs for the detail modal.

        ``destinations`` is the selected sandbox's ``GET .../destinations``
        answer (the panel fetches it as the detail opens), or an error
        string; ``None`` leaves the Destinations section out. ``run`` is the
        kept detached run's line (detached_run_text).
        """
        if self.view == "activity":
            event = self.selected_event()
            if event is None:
                return "", ()
            pairs = [
                ("Time", event.time.isoformat() if event.time else "-"),
                ("Sandbox", event.sandbox or "-"),
                ("Event", event.kind),
                ("Summary", event.summary),
            ]
            if event.host:
                pairs.append(("Destination", host_port(event.host, event.port)))
            category = reason_label(event.category)
            if category:
                pairs.append(("Category", category))
            tool_verdict = event.kind in {"tool.blocked", "tool.asked"}
            reason = verdict_reason(event.reason) if tool_verdict else reason_label(event.reason)
            if reason and reason != category:
                pairs.append(("Reason", reason))
            if tool_verdict:
                pairs.append(("Decided by", TOOL_BLOCK_DECIDED_BY))
            if event.blocked_destination:
                if event.unblocked:
                    unblock = f"{event.lifted_by or 'unblocked'} since"
                elif self.saved_unblock_ignored(event):
                    unblock = f"{ADMIN_UNBLOCK_IGNORED}; {ADMIN_UNBLOCK_NEXT}"
                elif self.admin.unblock_refused:
                    unblock = f"{ADMIN_MESSAGE}; {ADMIN_UNBLOCK_NEXT}"
                elif event.unblockable:
                    unblock = "press u"
                elif event.port == SSH_PORT:
                    unblock = "no unblock opens SSH: use an HTTPS remote"
                else:
                    unblock = "not unblockable here (private networks, metadata and your organization's blocks)"
                pairs.append(("Unblock", unblock))
            return "Activity", tuple(pairs)
        if self.view == "asks":
            ask = self.selected_ask()
            if ask is None:
                return "", ()
            pairs = [
                ("Sandbox", ask.sandbox),
                ("Ask", ask.id),
                ("Kind", ask.kind_label),
                ("Destination", ask.destination),
            ]
            if len(ask.endpoints) > 1:
                pairs.append(("Opens", ", ".join(ask.endpoints)))
            if ask.binary:
                pairs.append(("Binary", ask.binary))
            pairs.append(("Risk", "risky: private, IP-literal or host-local reach" if ask.risky else "-"))
            for label, value in (("Reason", ask.reason), ("Rationale", ask.rationale), ("Notes", ask.security_notes)):
                if value:
                    pairs.append((label, value))
            if ask.hit_count:
                pairs.append(("Attempts", str(ask.hit_count)))
            if ask.always_refusal:
                decide = f"a approve once · x reject (no always: {ask.always_refusal})"
            elif self.admin.unblock_refused:
                decide = f"a approve once · x reject (always-approve is {ADMIN_MESSAGE})"
            else:
                decide = "a approve · A always approve · x reject"
            pairs.append(("Decide", decide))
            return "Ask", tuple(pairs)
        row = self.selected_sandbox()
        if row is None:
            return "", ()
        pairs = [
            ("Name", row.name),
            ("Harness", row.harness_label),
            ("Backend", backend_label(row.backend)),
            ("Phase", row.phase or "-"),
            ("Up", row.uptime_text),
            ("Policy", row.policy_label),
            *((("Your policy", self.policy_line().replace("Your policy: ", "")),) if self.managed else ()),
            *((("Repo policy", row.repo_policy_text),) if row.repo_policy else ()),
            ("Skip-permissions", "on" if row.yolo else "off"),
            ("Project", f"{row.project} → {row.workdir} ({row.workdir_mode or '-'})" if row.project else "-"),
            ("Sites", f"{row.destinations} contacted, {row.blocked} blocked{_ai_sites_text(row)}"),
            ("Tool calls", f"{row.tool_calls} ({row.tool_blocked} blocked" + (f", {row.tool_asked} asked)" if row.tool_asked else ")")),
        ]
        if run:
            pairs.append(("Detached run", run))
        if row.hook_events_text:
            pairs.append(("Hook events", row.hook_events_text))
        if row.last_blocked:
            pairs.append(("Last tool block", verdict_reason(row.last_blocked)))
        if row.pending_approvals:
            pairs.append(("Asks waiting", str(row.pending_approvals)))
        if row.image:
            pairs.append(("Image", row.image))
        if row.process_tree:
            tree = self.processes.get(row.name) if row.running else None
            if tree:
                pairs.append(("Processes", "\n".join(tree)))
            else:
                pairs.append(("Processes", "none sampled yet (every 5 s while it runs)" if row.running else "none while it is stopped"))
        if row.copy_mode:
            pairs.append(("Pull", "P brings the work back: it shows the changes, then applies them or makes a branch"))
            pairs.append(("Undo", "reverts the last pull --apply (U)"))
        elif row.undo_available and row.undo_accepted:
            kept = "the last session's changes were kept, so the next start takes a new undo point"
            pairs.append(("Undo", f"available (U); {kept}"))
        else:
            pairs.append(("Undo", "available (U)" if row.undo_available else "no snapshot"))
        if isinstance(destinations, str):
            pairs.append(("Destinations", destinations))
        elif destinations is not None:
            pairs.extend(destination_pairs(destinations, row.name))
        if raised := self.alerts_text(row):
            pairs.append(("Alerts", raised))
        for alert in row.alerts:
            pairs.append(("Alert", alert))
        for violation in row.violations:
            pairs.append(("Policy clamp", violation))
        for warning in row.warnings:
            pairs.append(("Warning", warning))
        return f"Sandbox {row.name}", tuple(pairs)

    def total_count(self) -> int:
        """Tab-badge count: asks waiting plus distinct destinations ``u`` could lift."""
        blocks = {(row.sandbox, normalize_host(row.host)) for row in self.current_blocks() if row.unblockable}
        return len(self.asks) + len(blocks)

    def overview_line(self) -> str:
        """One line for Overview; empty when sandboxes were never set up."""
        state = self.state()
        if state in {"waiting", "off"}:
            return ""
        if state == "unreachable":
            return ""
        if state == "unavailable":
            reason = ACCOUNT_NOT_ALLOWED_REASON if self._account_denied() else self.status.reason
            return f"Sandboxes unavailable: {reason or 'see defenseclaw sandbox doctor'}"
        line = f"Sandboxes: {self.status.running} running / {self.status.sandboxes}"
        blocks = sum(row.blocked for row in self.rows)
        if blocks:
            line += f" · {blocks} blocked destination(s)"
        if self.asks:
            line += f" · {len(self.asks)} ask(s) waiting (7)"
        return line


def _ai_sites_text(row: SandboxRow) -> str:
    """The AI part of the Sites line, by destination kind (GAP-0319): "" without AI destinations."""
    parts = []
    if row.model_providers:
        parts.append(_plural(row.model_providers, "model provider", "model providers"))
    if row.harness_vendor:
        parts.append(_plural(row.harness_vendor, "harness vendor host", "harness vendor hosts"))
    if row.shadow_ai:
        parts.append(f"{row.shadow_ai} shadow AI")
    return f" · AI: {', '.join(parts)}" if parts else ""


# How a destination kind reads (sandboxapi Destination* kinds).
_DESTINATION_KINDS = {
    "model_provider": "model provider",
    "harness_vendor": "harness vendor",
    "other_ai_api": "shadow AI",
    "unknown_ai": "shadow AI?",
}

# The destination rows the detail lists; the CLI shows them all.
DETAIL_DESTINATIONS = 12


def _destination_program(row: dict[str, Any]) -> str:
    """sandboxcli.destinationBinary: the program that last connected; with the
    process tree on, its lineage, the process first, then its parents."""
    lineage = [_dict(p) for p in _list(row.get("lineage"))]
    if len(lineage) >= 2:
        return " ← ".join(
            _text(p.get("comm")) or _text(p.get("exe")).rsplit("/", 1)[-1] or str(_int(p.get("pid")))
            for p in lineage
        )
    binaries = [_text(b) for b in _list(row.get("binaries")) if _text(b)]
    return binaries[-1] if binaries else ""


def destination_pairs(response: Any, name: str, limit: int = DETAIL_DESTINATIONS) -> tuple[tuple[str, str], ...]:
    """The Destinations section of a sandbox's detail: one pair per host, shadow AI first, then the models."""
    item = _dict(response)
    rows = [_dict(r) for r in _list(item.get("destinations")) if _dict(r).get("host")]
    models = [_dict(m) for m in _list(item.get("models"))]
    if not rows and not models:
        return (("Destinations", "none reached yet"),)
    pairs: list[tuple[str, str]] = []
    for row in rows[:limit]:
        kind = _text(row.get("kind"))
        what = _DESTINATION_KINDS.get(kind, kind.replace("_", " ") or "other")
        # An AI provider, or why a refused host was refused, in words: the
        # category of any other row repeats its kind (GAP-0177).
        provider = _text(row.get("provider"))
        if not provider and kind == "blocked":
            provider = reason_label(_text(row.get("category")))
        if provider:
            what += f" ({provider})"
        # Failed counts what the proxy allowed and the host did not take
        # (sandboxcli.destinationRequests, GAP-0284).
        failed = _int(row.get("failed"))
        requests = _int(row.get("connections")) + _int(row.get("tunnels")) + failed
        refused = _int(row.get("refused")) + _int(row.get("blocked"))
        counts = _plural(requests, "request", "requests") + (f", {refused} refused" if refused else "")
        parts = [what, counts + (f", {failed} failed upstream" if failed else "")]
        if program := _destination_program(row):
            parts.append(program)
        pairs.append(("Destination", f"{_text(row.get('host'))} — " + " · ".join(parts)))
    if len(rows) > limit:
        pairs.append(("Destinations", f"+{len(rows) - limit} more: defenseclaw sandbox destinations {name}"))
    for model in models[:4]:
        calls = _int(model.get("calls"))
        label = " ".join(part for part in (_text(model.get("provider")), _text(model.get("model"))) if part) or "-"
        pairs.append(("Model calls", f"{label}: {calls}" + (f" ({_int(model.get('failed'))} failed)" if model.get("failed") else "")))
    return tuple(pairs)


def review_pairs(response: Any) -> tuple[tuple[str, str], ...]:
    """Label/value pairs for a ``POST /sandboxes/{name}/review`` answer.

    Scan warnings, flags and findings come before the file list: a skipped
    secret scan is a safety signal and must not sit below 25 file rows.
    """
    data = _dict(response)
    report = _dict(data.get("report"))
    pairs: list[tuple[str, str]] = []
    if data.get("summary"):
        pairs.append(("Summary", _text(data.get("summary"))))
    if data.get("risk_line"):
        pairs.append(("Can run code", _text(data.get("risk_line"))))
    if report:
        pairs.append(
            (
                "Changes",
                f"{_int(report.get('files_changed'))} file(s) (+{_int(report.get('insertions'))} "
                f"−{_int(report.get('deletions'))})",
            )
        )
        for warning in _list(report.get("warnings")):
            pairs.append(("Warning", _text(warning)))
        for flag in (_dict(f) for f in _list(report.get("flags"))):
            label = _text(flag.get("label") or flag.get("path"))
            severity = _text(flag.get("severity")).upper()
            detail = _text(flag.get("detail"))
            pairs.append((f"⚠ {severity}".strip(), f"{label}: {detail}" if detail else label))
        findings = _list(report.get("findings"))
        for finding in (_dict(f) for f in findings[:10]):
            title = _text(finding.get("title") or finding.get("rule_id") or finding.get("scanner"))
            location = _text(finding.get("location") or finding.get("path"))
            pairs.append(("Finding", f"{title} ({location})" if location else title))
        if len(findings) > 10:
            pairs.append(("", f"… and {len(findings) - 10} more finding(s) (defenseclaw sandbox review)"))
        changes = _list(report.get("changes"))
        for change in (_dict(c) for c in changes[:25]):
            pairs.append((f"  {_text(change.get('status'))}", _text(change.get("path"))))
        if len(changes) > 25:
            pairs.append(("", f"… and {len(changes) - 25} more (defenseclaw sandbox review --diff)"))
    if not pairs:
        pairs.append(("Summary", "No changes since the session started."))
    return tuple(pairs)


def _plural(count: int, one: str, many: str) -> str:
    return f"{count} {one if count == 1 else many}"


def _first(items: list[str], count: int) -> str:
    """``items`` joined, the first ``count`` of them (sandboxcli.firstN)."""
    shown = items[:count]
    if len(items) > count:
        shown.append(f"(+{len(items) - count} more)")
    return ", ".join(shown)


def _ignored(result: dict[str, Any]) -> list[dict[str, Any]]:
    return [_dict(c) for c in _list(result.get("ignored")) if _dict(c).get("path")]


def undo_unrestored(response: Any) -> tuple[dict[str, Any], ...]:
    """The changes undo cannot put back (``UndoResult.Unrestored``).

    Files the snapshot holds no copy of: what git ignores and, outside git,
    dependency folders. Undo deletes Python bytecode caches (removed) and puts
    back the directories its undo point keeps a copy of (restored,
    ``sandbox.workdir.undo_ignored``).
    """
    result = _dict(_dict(response).get("result"))
    return tuple(c for c in _ignored(result) if not c.get("removed") and not c.get("restored"))


def undo_unrestored_lines(response: Any, limit: int = 8) -> tuple[str, ...]:
    """One warning per change undo cannot restore, with what to do (sandboxcli.printUnrestored)."""
    unrestored = undo_unrestored(response)
    lines: list[str] = []
    for change in unrestored[:limit]:
        path = _text(change.get("path"))
        parts = []
        if touched := _int(change.get("added")) + _int(change.get("modified")):
            parts.append(f"{_plural(touched, 'file', 'files')} added or changed")
        if deleted := _int(change.get("deleted")):
            parts.append(f"{_plural(deleted, 'file', 'files')} deleted")
        what = ", ".join(parts) + " during the session"
        executables = [_text(e).removeprefix(path) for e in _list(change.get("executables"))]
        count = _int(change.get("executable_count"))
        if count:
            what += ", including " + ", ".join(executables)
            if count > len(executables):
                what += f" and {count - len(executables)} more that run on this machine"
        remedy = _text(change.get("remedy"))
        if change.get("over_cap"):
            remedy += " (its copy would pass sandbox.workdir.undo_ignored.max_mb)"
        lines.append(f"undo cannot restore {path} ({what})" + (f": {remedy}" if remedy else ""))
    if len(unrestored) > limit:
        lines.append(
            f"… and {len(unrestored) - limit} more places undo cannot restore (`defenseclaw sandbox review` lists them)"
        )
    return tuple(lines)


def undo_preview_lines(response: Any, unrestored_limit: int = 8) -> tuple[str, ...]:
    """What undo would change and what it cannot put back (sandboxcli.printUndo)."""
    data = _dict(response)
    result = _dict(data.get("result"))
    lines: list[str] = []
    if data.get("summary"):
        lines.append(_text(data.get("summary")))
    changes = _list(result.get("changes"))
    if changes:
        paths = [_text(_dict(c).get("path")) for c in changes[:5]]
        more = f" and {len(changes) - 5} more" if len(changes) > 5 else ""
        lines.append(f"{len(changes)} file(s) go back to the snapshot: {', '.join(paths)}{more}.")
    head_before, head_after = _text(result.get("head_before")), _text(result.get("head_after"))
    branch_before, branch_after = _text(result.get("branch_before")), _text(result.get("branch_after"))
    if branch_before and branch_before != branch_after:
        lines.append(f"Switches back to branch {branch_before} at {head_before[:7] or 'its snapshot commit'}.")
    elif head_before and head_before != head_after:
        on = f" ({branch_before})" if branch_before else ""
        lines.append(
            f"Resets HEAD{on} from {head_after[:7] or 'none'} back to {head_before[:7]} "
            "(undo saves the session's state first)."
        )
    refs = _list(result.get("ref_changes"))
    if refs:
        lines.append(f"{len(refs)} branch/tag change(s) reset.")
    control = [_text(c) for c in _list(result.get("control_changes"))]
    if control:
        lines.append(f"Resets {_plural(len(control), 'git control file', 'git control files')}: {_first(control, 6)}.")
    if lost := len(_list(result.get("lost_objects"))):
        lines.append(f"Brings back {_plural(lost, 'pre-session commit', 'pre-session commits')} the session deleted.")
    if hidden := len(_list(result.get("hidden_removed"))):
        lines.append(f"Removes {_plural(hidden, 'file', 'files')} the session hid from git with changed ignore rules.")
    nested = _list(result.get("nested_repos"))
    if nested:
        lines.append(f"{len(nested)} planted git repositor{'y' if len(nested) == 1 else 'ies'} removed.")
    for change in _ignored(result):
        if change.get("removed"):
            touched = _int(change.get("added")) + _int(change.get("modified"))
            lines.append(
                f"Removes {_plural(touched, 'file', 'files')} the session wrote to {_text(change.get('path'))} "
                "(a Python bytecode cache)."
            )
        elif change.get("restored"):
            lines.append(f"Restores {_text(change.get('path'))} from the copy the undo point keeps.")
    for pinned in _list(result.get("pinned_changes")):
        lines.append(f"{_text(pinned)} changed on this machine during the session; it is kept.")
    lines.extend(undo_unrestored_lines(response, unrestored_limit))
    return tuple(lines)


def undo_preview_text(response: Any, unrestored_limit: int = 8) -> str:
    """What undo would change, one line each, for the confirmation."""
    lines = undo_preview_lines(response, unrestored_limit)
    return "\n".join(lines) or "Nothing changed since the snapshot; undo has nothing to do."


def undo_is_empty(response: Any) -> bool:
    """Whether undo has nothing to put back (``UndoResult.Empty``).

    Changes undo cannot restore do not count (undo_unrestored lists them);
    bytecode caches it would delete, and kept directories it would restore, do.
    """
    result = _dict(_dict(response).get("result"))
    if not result:
        return True
    lists = ("changes", "ref_changes", "control_changes", "nested_repos", "lost_objects")
    if any(_list(result.get(key)) for key in lists):
        return False
    if any(change.get("removed") or change.get("restored") for change in _ignored(result)):
        return False
    return _text(result.get("head_before")) == _text(result.get("head_after")) and _text(
        result.get("branch_before")
    ) == _text(result.get("branch_after"))


def undo_done_text(response: Any, name: str) -> str:
    """What a finished undo restored, except what it could not (sandboxcli.undoDone)."""
    data = _dict(response)
    message = _text(data.get("summary")) or f"{name}: the project folder is back to its pre-session snapshot"
    kept = [_text(c.get("path")) for c in _ignored(_dict(data.get("result"))) if c.get("restored")]
    if kept:
        message += f" ({_first(kept, 6)} too, from the copy the undo point keeps)"
    left = [_text(c.get("path")) for c in undo_unrestored(response)]
    if left:
        message += f", except {_first(left, 6)} (undo cannot restore them)"
    return message
