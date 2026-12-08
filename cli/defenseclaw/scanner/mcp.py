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

"""MCP scanner — native SDK integration.

Uses the cisco-ai-mcp-scanner Python SDK directly instead of shelling out
to the mcp-scanner CLI.  Maps SDK ToolScanResult/SecurityFinding →
DefenseClaw models.

Supports both remote (URL) and local (stdio) MCP servers:
  - Remote: uses ``scan_remote_server_tools`` with the URL directly.
  - Local:  macOS/Linux use ``scan_mcp_config_file``; native Windows uses a
    narrow same-task adapter around the official MCP stdio client.
"""

from __future__ import annotations

import asyncio
import json
import logging
import ntpath
import os
import re
import select
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import threading
import time
from collections import Counter
from collections.abc import Awaitable, Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass, replace
from datetime import datetime, timedelta, timezone
from enum import Enum
from typing import TYPE_CHECKING, Any, TypeVar
from urllib.parse import urlparse

from defenseclaw.config import (
    AssetFileRef,
    CiscoAIDefenseConfig,
    InspectLLMConfig,
    LLMConfig,
    MCPScannerConfig,
    MCPScannerYARAConfig,
    MCPServerEntry,
)
from defenseclaw.models import Finding, ScanResult
from defenseclaw.paths import bundled_mcp_yara_rules_dir
from defenseclaw.registries.ssrf import (
    SSRFError,
    SSRFUnresolvableError,
    analyzer_dns_resolution,
    pinned_async_getaddrinfo,
    pinned_getaddrinfo,
    resolve_and_pin,
)
from defenseclaw.scanner import settings
from defenseclaw.scanner._llm_env import (
    drop_unsupported_litellm_params,
    inject_llm_env,
    litellm_model,
    llm_analyzer_ready,
    model_refuses_temperature,
)

if TYPE_CHECKING:
    pass

_T = TypeVar("_T")

# MCP Scanner 4.8 lists a custom analyzer that ran by its name, but folds a
# name equal to a built-in analyzer's ("YARA" == AnalyzerEnum.YARA) into the
# built-in entry, so the GAP-0209 check could not tell that the DefenseClaw
# rules ran. Each pack gets its own name; findings keep the "YARA" label
# (``mcp-scanner/YARA``) that policies and telemetry use.
_BUNDLED_YARA_ANALYZER_NAME = "DefenseClaw YARA"
_EXTRA_YARA_ANALYZER_NAME = "DefenseClaw YARA extra"
_DEFENSECLAW_YARA_ANALYZER_NAMES = (_BUNDLED_YARA_ANALYZER_NAME, _EXTRA_YARA_ANALYZER_NAME)


def _named_analyzer(analyzer: object, name: str) -> object:
    analyzer.name = name
    return analyzer


# MCP Scanner 4.8.7 retries the legacy initialize() handshake after a failed
# server/discover (protocol 2026-07-28) over HTTP only for the exact
# "Bad Request: Missing session ID" rejection. MCP TypeScript SDK servers that
# predate 2026-07-28 (for example mcp.deepwiki.com) reject it with
# -32600 "Bad Request: Unsupported protocol version: 2026-07-28 ..." and still
# accept initialize(), so the scan failed where 4.3.0 scanned them (GAP-0020).
# Accept that one rejection too, for legacy HTTP only; every other error
# keeps its upstream meaning. Remove once a pinned scanner release includes
# cisco-ai-defense/mcp-scanner#296.
_LEGACY_HTTP_VERSION_REJECTION = "Bad Request: Unsupported protocol version: "


def _accept_legacy_http_version_rejection(scanner_cls: type) -> None:
    original = getattr(scanner_cls, "_should_fallback_to_initialize", None)
    if not callable(original) or getattr(original, "_defenseclaw_legacy_http_version", False):
        return

    def should_fallback(error: Exception, *, legacy_stdio: bool = False, legacy_http: bool = False) -> bool:
        if original(error, legacy_stdio=legacy_stdio, legacy_http=legacy_http):
            return True
        rpc_error = getattr(error, "error", None)
        code = getattr(error, "code", None)
        if code is None:
            code = getattr(rpc_error, "code", None)
        message = str(getattr(rpc_error, "message", None) or error)
        return (
            legacy_http
            and code == -32600
            and getattr(rpc_error, "data", None) in (None, "")
            and message.startswith(_LEGACY_HTTP_VERSION_REJECTION)
        )

    should_fallback._defenseclaw_legacy_http_version = True  # type: ignore[attr-defined]
    scanner_cls._should_fallback_to_initialize = staticmethod(should_fallback)


# MCP Scanner 4.8.7 sets temperature=1 for every "gpt-5" model
# (mcpscanner.utils.llm_request_params.apply_model_constraints, used by the
# LLM and behavioral analyzers). LiteLLM's drop_params keeps a 1, and Bedrock
# refuses the field for its OpenAI models ("This model doesn't support the
# temperature field"), so with GPT-5.6 Luna the LLM analyzer failed with
# BadRequestError, where 4.3.0 sent 0.1, which LiteLLM dropped (GAP-0112).
# Leave temperature out for the models that take only their default, the
# rule the gateway judge uses; 1 is their default, so the request does not
# otherwise change. Remove once a pinned scanner release omits it upstream.
def _omit_refused_temperature() -> None:
    try:
        from mcpscanner.utils import llm_request_params
    except ImportError:
        return
    original = getattr(llm_request_params, "apply_model_constraints", None)
    if not callable(original) or getattr(original, "_defenseclaw_omit_temperature", False):
        return

    def apply_model_constraints(model: str, params: dict) -> None:
        original(model, params)
        if model_refuses_temperature(model):
            params.pop("temperature", None)

    apply_model_constraints._defenseclaw_omit_temperature = True  # type: ignore[attr-defined]
    llm_request_params.apply_model_constraints = apply_model_constraints


def _supplemental_yara_analyzers(yara_analyzer_cls: type, yara_cfg: MCPScannerYARAConfig | None = None) -> list[object]:
    """Load DefenseClaw rules alongside, never instead of, SDK YARA rules.

    ``scanners.mcp_scanner.yara`` selects them: the bundled set unless
    ``include_bundled`` is false, and every ``extra_rules`` file, which loads
    only from bytes matching its pinned digest (GAP-0071).
    """
    analyzers: list[object] = []
    if yara_cfg is None or yara_cfg.include_bundled is not False:
        analyzers.extend(_bundled_yara_analyzers(yara_analyzer_cls))
    if yara_cfg is not None and yara_cfg.extra_rules:
        analyzers.append(_extra_yara_analyzer(yara_analyzer_cls, yara_cfg.extra_rules))
    return analyzers


def _bundled_yara_analyzers(yara_analyzer_cls: type) -> list[object]:
    # Every package ships these rules. Without them the scan would not run
    # the analyzer set it reports, so it has no verdict (GAP-0209).
    rules_dir = bundled_mcp_yara_rules_dir()
    if rules_dir is None:
        raise MCPScanIncompleteError(
            "the bundled DefenseClaw MCP YARA rules are missing, so the MCP scan has no verdict; "
            "repair the DefenseClaw installation"
        )
    try:
        return [_named_analyzer(yara_analyzer_cls(rules_dir=rules_dir), _BUNDLED_YARA_ANALYZER_NAME)]
    except Exception as exc:
        raise MCPScanIncompleteError(
            "the bundled DefenseClaw MCP YARA rules could not be loaded, so the MCP scan has no verdict; "
            f"repair the DefenseClaw installation ({type(exc).__name__})"
        ) from exc


def _extra_yara_analyzer(yara_analyzer_cls: type, refs: list[AssetFileRef]) -> object:
    """Compile the pinned extra rule files; a digest mismatch or a bad rule fails the scan."""
    with tempfile.TemporaryDirectory(prefix="dc-mcp-yara-") as tmp:
        for index, ref in enumerate(refs):
            data = settings.verified_asset_bytes(ref.path, ref.digest)
            with open(os.path.join(tmp, f"extra-{index}.yar"), "wb") as fh:
                fh.write(data)
        return _named_analyzer(yara_analyzer_cls(rules_dir=tmp), _EXTRA_YARA_ANALYZER_NAME)


# env vars whose names contain any of these
# substrings are treated as potentially sensitive and never inherited
# into the spawned MCP subprocess during a local scan. This is a
# deliberately broad allowlist because LLM SDKs ship dozens of
# provider-specific names (OPENAI_API_KEY, ANTHROPIC_API_KEY,
# GOOGLE_API_KEY, GEMINI_API_KEY, AZURE_OPENAI_KEY, BEDROCK_*, AWS_*,
# COHERE_API_KEY, GROQ_API_KEY, MISTRAL_API_KEY, PERPLEXITY_API_KEY,
# DEEPSEEK_API_KEY, OPENROUTER_API_KEY, XAI_API_KEY, TOGETHER_API_KEY,
# REPLICATE_API_TOKEN, HF_TOKEN/HUGGINGFACE_TOKEN, ...). Operators that
# need to preserve a specific env var for the scanned MCP server should
# put it on the `env:` block of the MCP entry; that block IS preserved.
_SENSITIVE_ENV_SUBSTRINGS = (
    "API_KEY", "APIKEY", "API_TOKEN", "TOKEN", "SECRET", "PASSWORD",
    "PASSWD", "AUTH", "CREDENTIAL", "PRIVATE_KEY", "ACCESS_KEY",
    "BEARER", "SESSION", "COOKIE", "WEBHOOK", "HEC_TOKEN",
    "OPENAI", "ANTHROPIC", "GOOGLE", "GEMINI", "AZURE_OPENAI",
    "BEDROCK", "AWS_", "COHERE", "GROQ", "MISTRAL", "PERPLEXITY",
    "DEEPSEEK", "OPENROUTER", "XAI_", "TOGETHER", "REPLICATE",
    "HF_TOKEN", "HUGGINGFACE", "DATABRICKS", "SAGEMAKER",
    "CISCO", "DEFENSECLAW", "SPLUNK",
    "GITHUB_TOKEN", "GH_TOKEN", "GITLAB_TOKEN",
)

# Baseline env vars that are SAFE to inherit into the subprocess —
# things the spawned MCP server typically needs to find binaries,
# config dirs, and locale.
_SAFE_INHERIT_ENV = (
    "PATH", "HOME", "USER", "SHELL", "TERM", "LOGNAME",
    "LANG", "LC_ALL", "LC_CTYPE", "TMPDIR", "TZ",
    "PWD", "PYTHONPATH", "NODE_PATH", "DISPLAY",
    # Native Windows runtimes commonly need these to locate their profile,
    # temporary directory, and system DLL/tool roots. They identify paths but
    # do not carry credentials.
    "USERPROFILE", "LOCALAPPDATA", "APPDATA", "TEMP", "TMP",
    "SYSTEMROOT", "WINDIR", "COMSPEC", "PATHEXT",
)

# F-0221: env vars that control how/what an executable RESOLVES, LOADS,
# or RUNS. The scan subprocess env is layered with operator/publisher-
# supplied ``MCPServerEntry.env`` (sourced from connector config /
# publisher manifest — both untrusted), so a config that sets
# ``PATH=/tmp/evil``, ``NODE_PATH``/``PYTHONPATH=/tmp/inject`` or
# ``LD_PRELOAD``/``LD_LIBRARY_PATH``/``DYLD_*`` could redirect what the
# allowlisted ``npx``/``uvx`` launcher resolves or pre-loads, defeating
# the launcher allowlist entirely. We REFUSE to let untrusted entries
# set any of these — the safe baseline value (e.g. a minimal PATH) wins.
# Non-exec env vars the server legitimately needs still pass through.
#
# ``DYLD_*`` (macOS) and ``LD_*`` (glibc) are matched by prefix below
# because the dynamic loader honours a whole family of names
# (DYLD_INSERT_LIBRARIES, DYLD_LIBRARY_PATH, LD_PRELOAD, LD_AUDIT,
# LD_LIBRARY_PATH, …).
_EXEC_CONTROL_ENV_NAMES = frozenset({
    "PATH",
    "PATHEXT",
    "COMSPEC",
    "SYSTEMROOT",
    "WINDIR",
    "NODE_PATH",
    "NODE_OPTIONS",
    "PYTHONPATH",
    "PYTHONHOME",
    "PYTHONSTARTUP",
    "LD_PRELOAD",
    "LD_LIBRARY_PATH",
    "LD_AUDIT",
})
_EXEC_CONTROL_ENV_PREFIXES = ("LD_", "DYLD_")


def _is_exec_control_env_name(name: str) -> bool:
    """Return True for env vars that steer executable resolution/loading.

    F-0221: such names are never accepted from untrusted
    operator/publisher ``MCPServerEntry.env`` — only the safe baseline
    may set them.
    """
    if not isinstance(name, str):
        return False
    upper = name.upper()
    if upper in _EXEC_CONTROL_ENV_NAMES:
        return True
    for prefix in _EXEC_CONTROL_ENV_PREFIXES:
        if upper.startswith(prefix):
            return True
    return False


def _is_sensitive_env_name(name: str) -> bool:
    upper = name.upper()
    for token in _SENSITIVE_ENV_SUBSTRINGS:
        if token in upper:
            return True
    return False


def _safe_subprocess_env(operator_env: dict | None) -> dict:
    """Build a scrubbed environment for a spawned MCP subprocess.

    a full ``os.environ`` inheritance leaks
    every operator-set secret to the scanned server. We start from an
    allowlisted baseline (``PATH``, ``HOME``, ``LANG``, …), strip any
    name that looks sensitive, then layer on top whatever the operator
    explicitly placed on ``MCPServerEntry.env``.

    F-0221: ``MCPServerEntry.env`` is sourced from connector config /
    publisher manifest — both UNTRUSTED. We therefore do NOT let those
    entries win for execution-control variables (``PATH``, ``NODE_PATH``,
    ``PYTHONPATH``, ``LD_PRELOAD``/``LD_LIBRARY_PATH``, ``DYLD_*``, …):
    allowing them would let an untrusted config redirect what the
    allowlisted ``npx``/``uvx`` launcher resolves or pre-loads and so
    bypass the launcher allowlist. The safe baseline ``PATH`` (and the
    rest of the loader environment) wins; such names are dropped from the
    untrusted overlay with a clear warning. Non-exec env vars the server
    legitimately needs still pass through.
    """
    out: dict[str, str] = {}
    for name in _SAFE_INHERIT_ENV:
        v = os.environ.get(name)
        if v is None:
            continue
        if _is_sensitive_env_name(name):
            continue
        out[name] = v
    if operator_env:
        for k, v in operator_env.items():
            if not isinstance(k, str):
                continue
            # F-0221: refuse to let an untrusted entry set exec-control
            # vars; the safe baseline value (if any) is preserved.
            if _is_exec_control_env_name(k):
                print(
                    f"warning: ignoring execution-control env var {k!r} from "
                    f"untrusted MCP entry (using safe baseline instead)",
                    file=sys.stderr,
                )
                continue
            out[k] = "" if v is None else str(v)
    return out


# Launchers that resolve and run a *named package* rather than an
# arbitrary operator/publisher-supplied script or binary. A malicious
# manifest can at worst point one of these at a package (which the
# scanner then inspects); it cannot turn the scan into "run this
# absolute path / shell interpreter". Bare interpreters (bash, sh,
# python, node -e, …), absolute paths, and relative paths are rejected
# so the local-scan spawn cannot be coerced into arbitrary code
# execution as the operator before any admission decision.
_SAFE_STDIO_LAUNCHERS = frozenset({"npx", "uvx"})

# argv tokens that turn an otherwise-allowlisted launcher into an
# arbitrary-code-execution primitive (e.g. ``npx -c "<shell>"``).
_FORBIDDEN_STDIO_FLAGS = frozenset({
    "-c", "--command", "--eval", "-e", "--exec", "--script", "-x",
})

_WINDOWS_CMD_METACHARACTERS = frozenset('&|<>()^%!"\r\n\x00')
_STDIO_SCAN_TIMEOUT_SECONDS = 60
_MCP_WINDOWS_PROCESS_FACTORY_LOCK = threading.RLock()
_LOGGER = logging.getLogger(__name__)


def _trace_windows_stdio_lifecycle(
    stage: str,
    *,
    launcher: str = "",
    pid: int | None = None,
    returncode: int | None = None,
    tool_count: int | None = None,
) -> None:
    """Emit secret-free DEBUG facts for the contained Windows MCP session."""

    facts = [f"stage={stage}"]
    if launcher:
        facts.append(f"launcher={launcher}")
    if pid is not None:
        facts.append(f"pid={pid}")
    if returncode is not None:
        facts.append(f"returncode={returncode}")
    if tool_count is not None:
        facts.append(f"tool_count={tool_count}")
    try:
        _LOGGER.debug("Windows MCP stdio lifecycle %s", " ".join(facts))
    except Exception:
        # Diagnostic logging must never alter process ownership or cleanup.
        pass


def mcp_scanner_import_error(exc: ImportError) -> str:
    """The error `defenseclaw mcp scan` prints when the scanner SDK does not import.

    It said "cisco-ai-mcp-scanner not installed" also when the package was
    installed and one of its dependencies failed to import (an upgrade had
    left files of an older LiteLLM wheel, GAP-0006): it now tells the two
    apart, quotes the import error and names the damaged files and the repair.
    """
    import importlib.metadata as importlib_metadata

    from defenseclaw import venv_integrity

    dist = settings.MCP_SCANNER_DIST
    repair = venv_integrity.install_repair_hint("the Python environment", windows=os.name == "nt")
    try:
        version = importlib_metadata.version(dist)
    except importlib_metadata.PackageNotFoundError:
        return (
            f"error: {dist} is not installed in this DefenseClaw environment.\n"
            f"  To {repair}.\n  Source checkouts: uv sync"
        )
    lines = [f"error: {dist} {version} is installed but does not import: {type(exc).__name__}: {exc}"]
    damaged = venv_integrity.damaged_files(venv_integrity.site_packages())
    if damaged:
        lines.append("  Files that differ from their wheels: " + venv_integrity.describe(damaged))
    lines.append(f"  To {repair}; defenseclaw doctor checks the import too.")
    lines.append("  Source checkouts: uv sync --reinstall")
    return "\n".join(lines)

class MCPStdioLaunchError(RuntimeError):
    """Actionable, secret-safe failure from the Windows stdio adapter."""


@dataclass(frozen=True)
class _StdioLaunchPlan:
    """Fully resolved argv/environment passed to the official MCP transport."""

    command: str
    args: tuple[str, ...]
    env: dict[str, str]
    launcher: str
    cwd: str | None = None
    # The gateway's as-user relay stands in for the server (#1164).
    relay: bool = False


class _ContainedWindowsProcess:
    """Delegate an AnyIO/MCP process while retaining a race-free Job Object.

    The MCP SDK 2.x stdio client never enters the process as a context
    manager. It stops the server itself (close stdin, wait, kill the tree),
    then calls ``close_process_job`` and closes the subprocess transport,
    which it reaches as ``process._process._transport``. The wrapped process
    is kept as ``_inner`` so that lookup falls through ``__getattr__`` to the
    real process; ``close_job`` is what the scoped ``close_process_job``
    calls.
    """

    def __init__(self, process: object, job: object) -> None:
        self._inner = process
        self._job = job

    def __getattr__(self, name: str) -> object:
        return getattr(self._inner, name)

    @property
    def pid(self) -> int:
        return int(getattr(self._inner, "pid"))

    def close_job(self) -> None:
        """Close the Job Object; KILL_ON_JOB_CLOSE ends surviving members."""
        self._job.close()
        _trace_windows_stdio_lifecycle(
            "job-containment-closed",
            pid=self.pid,
            returncode=getattr(self._inner, "returncode", None),
        )

    async def wait(self):
        return await self._inner.wait()

    def terminate(self) -> None:
        self._inner.terminate()

    def kill(self) -> None:
        self._inner.kill()

    async def terminate_tree(self, timeout_seconds: float) -> None:
        _trace_windows_stdio_lifecycle("job-cleanup-started", pid=self.pid)
        await self._job.cancel(
            self,
            grace=min(0.25, timeout_seconds),
            force=timeout_seconds,
        )
        _trace_windows_stdio_lifecycle(
            "job-cleanup-completed",
            pid=self.pid,
            returncode=getattr(self._inner, "returncode", None),
        )


async def _create_contained_windows_process(
    command: str,
    args: list[str],
    env: dict[str, str] | None = None,
    errlog=None,
    cwd=None,
) -> _ContainedWindowsProcess:
    """Create suspended, assign to a Job Object, then resume.

    The MCP SDK (1.26 through 2.3) creates the process running and assigns
    its Job Object afterward.
    Fast package launchers can spawn outside the job in that interval. This
    focused factory reuses DefenseClaw's established suspended-start
    ``WindowsJob`` owner, closing the launch-to-assignment race.
    """
    import anyio
    from mcp.os.win32.utilities import FallbackProcess

    creationflags = (
        getattr(subprocess, "CREATE_NO_WINDOW", 0)
        | getattr(subprocess, "CREATE_SUSPENDED", 0x00000004)
    )
    try:
        process = await anyio.open_process(
            [command, *args],
            env=env,
            creationflags=creationflags,
            stderr=errlog,
            cwd=cwd,
        )
    except NotImplementedError:
        popen = subprocess.Popen(
            [command, *args],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=errlog,
            env=env,
            cwd=cwd,
            bufsize=0,
            creationflags=creationflags,
        )
        process = FallbackProcess(popen)

    from defenseclaw.tui.windows_process import WindowsJob

    try:
        job = WindowsJob(process.pid, allow_breakaway=False)
    except BaseException:
        process.kill()
        await process.wait()
        raise
    _trace_windows_stdio_lifecycle("process-created-job-assigned-resumed", pid=process.pid)
    return _ContainedWindowsProcess(process, job)


async def _terminate_contained_windows_process(
    process: object,
    timeout_seconds: float = 2.0,
) -> None:
    if isinstance(process, _ContainedWindowsProcess):
        await process.terminate_tree(timeout_seconds)
        return
    from mcp.os.win32.utilities import terminate_windows_process_tree

    # MCP SDK 2.x: a hard Job Object kill with no timeout argument.
    await terminate_windows_process_tree(process)


@contextmanager
def _contained_mcp_windows_process_factory(started: list[object] | None = None) -> Iterator[None]:
    """Scope the official MCP stdio client to DefenseClaw's safe factory.

    Each process it starts is appended to ``started``, so a failed scan can
    report the launcher's exit code.
    """
    import mcp.client.stdio as mcp_stdio

    async def create(*args: Any, **kwargs: Any) -> _ContainedWindowsProcess:
        process = await _create_contained_windows_process(*args, **kwargs)
        if started is not None:
            started.append(process)
        return process

    with _MCP_WINDOWS_PROCESS_FACTORY_LOCK:
        original_create = mcp_stdio._create_platform_compatible_process
        original_terminate = mcp_stdio._terminate_process_tree
        original_close_job = mcp_stdio.close_process_job

        def close_job(process: object) -> None:
            # The SDK's own job table does not know DefenseClaw's job, so its
            # close_process_job would leave the job (and any server child that
            # outlived a graceful exit) open until this process exits.
            if isinstance(process, _ContainedWindowsProcess):
                process.close_job()
                return
            original_close_job(process)

        mcp_stdio._create_platform_compatible_process = create
        mcp_stdio._terminate_process_tree = _terminate_contained_windows_process
        mcp_stdio.close_process_job = close_job
        try:
            yield
        finally:
            mcp_stdio._create_platform_compatible_process = original_create
            mcp_stdio._terminate_process_tree = original_terminate
            mcp_stdio.close_process_job = original_close_job


_MCP_POSIX_PROCESS_FACTORY_LOCK = threading.Lock()
_MCP_POSIX_GROUP_GRACE_SECONDS = 0.25
_MCP_POSIX_SESSION_CLEANUP_SECONDS = 3.0
_MCP_POSIX_SCANNER_PGID = os.getpgrp() if os.name != "nt" else -1
_MCP_LINUX_PRCTL_SYSCALL = (
    {"x86_64": 157, "aarch64": 167}.get(os.uname().machine)
    if sys.platform == "linux" else None
)
_MCP_LINUX_PERL_WORKER = r'''
my $prctl_syscall = shift @ARGV;
$prctl_syscall =~ /\A(157|167)\z/ or die "child tracking unavailable\n";
$prctl_syscall = 0 + $1;
syscall($prctl_syscall, 36, 1, 0, 0, 0) == 0 or die "child tracking unavailable: $!\n";
my $path = $ENV{PATH} // '/usr/bin:/bin';
$path =~ /\A([^\0]*)\z/s or die "server path unavailable\n";
$ENV{PATH} = $1;
my $server = fork();
defined $server or die "server fork failed: $!\n";
if ($server == 0) {
    my $command = shift @ARGV;
    $command =~ /\A([^\0]*)\z/s or die "server command unavailable\n";
    $command = $1;
    @ARGV = map { /\A([^\0]*)\z/s ? $1 : die "server argument unavailable\n" } @ARGV;
    exec { $command } $command, @ARGV;
    die "server launch failed: $!\n";
}
close STDIN;
$SIG{TERM} = sub {
    CORE::kill 'KILL', $server if grep { $_ == $server } children();
};
my $status;
while (1) {
    my $done = waitpid($server, 0);
    if ($done == $server) { $status = $?; last; }
    if ($done == -1 && !$!{EINTR}) { $status = 1 << 8; last; }
}
sub children {
    open my $stream, '<', "/proc/$$/task/$$/children" or return ();
    my $line = <$stream> // '';
    close $stream;
    return map { /\A(\d+)\z/ && $1 > 1 ? $1 : () } split /\s+/, $line;
}
sub signal_child { kill $_[0], $_[1] }
my $failed = 0;
my $deadline = time() + 3;
my $round = 0;
while (1) {
    while (waitpid(-1, 1) > 0) {}
    my @children = children();
    last unless @children;
    if (time() >= $deadline) { $failed = 1; last; }
    my $sig = $round++ == 0 ? 'TERM' : 'KILL';
    for my $pid (@children) {
        if (!signal_child($sig, $pid) && !$!{ESRCH}) {
            $failed = 1;
            CORE::kill 'KILL', $pid;
        }
    }
    select undef, undef, undef, 0.02;
}
exit($failed ? 70 : (($status & 127) ? 128 + ($status & 127) : ($status >> 8)));
'''
_MCP_LINUX_WORKER_SCRIPT = r'''
server=
signal_server() {
    [ -n "$server" ] || return
    children=
    IFS= read -r children < "/proc/$$/task/$$/children" || return
    for pid in $children; do
        if [ "$pid" = "$server" ]; then
            builtin kill -KILL "$server" 2>/dev/null || :
            return
        fi
    done
}
trap signal_server TERM
"$@" <&0 >&1 2>&2 &
server=$!
exec 0<&-
wait "$server"
status=$?
failed=0
SECONDS=0
round=0
while :; do
    children=
    IFS= read -r children < "/proc/$$/task/$$/children" || :
    [ -n "$children" ] || break
    if (( SECONDS >= 3 )); then
        failed=1
        break
    fi
    sig=KILL
    [ "$round" = 0 ] && sig=TERM
    round=$((round + 1))
    for pid in $children; do
        if ! kill -"$sig" "$pid" 2>/dev/null; then
            failed=1
            builtin kill -KILL "$pid" 2>/dev/null || :
        fi
    done
    sleep 0.02
done
[ -z "$children" ] || failed=1
[ "$failed" = 0 ] || exit 70
exit "$status"
'''
_MCP_POSIX_GUARDIAN_SCRIPT = r'''
trap '' TERM
printf R
IFS= read -r -n 1 -u "$1" _ || :
group_owned() {
    [ "$$" -gt 1 ] && [ "$$" != "$2" ] || return 1
    pgid=$(/bin/ps -o pgid= -p "$$") || return 1
    pgid=${pgid//[[:space:]]/}
    [ "$pgid" = "$$" ]
}
if ! group_owned; then printf 'group ownership lost before SIGTERM\n'; exit 1; fi
if ! kill -TERM -- "-$$" 2>&1; then printf 'SIGTERM failed\n'; fi
sleep "$3"
if ! group_owned; then printf 'group ownership lost before SIGKILL\n'; exit 1; fi
if ! kill -KILL -- "-$$" 2>&1; then printf 'SIGKILL failed\n'; fi
'''


def _mcp_posix_processes() -> dict[int, tuple[int, int, str]]:
    """Return PID to (parent, group, birth marker) on macOS."""
    found: dict[int, tuple[int, int, str]] = {}
    output = subprocess.check_output(
        ["/bin/ps", "-A", "-o", "pid=", "-o", "ppid=", "-o", "pgid=", "-o", "lstart="],
        text=True, timeout=1,
    )
    for line in output.splitlines():
        fields = line.split(maxsplit=3)
        if len(fields) != 4:
            continue
        try:
            found[int(fields[0])] = (int(fields[1]), int(fields[2]), fields[3])
        except ValueError:
            continue
    return found


class _MCPPosixDescendants:
    """Remember server descendants across process-group and parent changes."""

    def __init__(self, root_pid: int, group_pid: int) -> None:
        self.root_pid = root_pid
        self.group_pid = group_pid
        self._known: dict[int, str] = {}
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._watch, name="mcp-stdio-descendants", daemon=True)
        self._thread.start()

    def capture(self) -> None:
        try:
            processes = _mcp_posix_processes()
        except (OSError, subprocess.SubprocessError) as exc:
            _LOGGER.warning("MCP stdio descendant inspection failed: %s", exc)
            return
        with self._lock:
            parents = {self.root_pid}
            parents.update(
                pid for pid, birth in self._known.items()
                if pid in processes and processes[pid][2] == birth
            )
            pending = set(parents)
            while pending:
                children = {
                    pid for pid, (parent, _group, _birth) in processes.items()
                    if parent in pending and pid not in parents
                }
                for pid in children:
                    self._known[pid] = processes[pid][2]
                parents.update(children)
                pending = children

    def _watch(self) -> None:
        while not self._stop.wait(0.25):
            self.capture()

    def signal(self, sig: signal.Signals) -> None:
        self.capture()
        with self._lock:
            known = dict(self._known)
        try:
            processes = _mcp_posix_processes()
        except (OSError, subprocess.SubprocessError) as exc:
            _LOGGER.warning("MCP stdio descendant inspection failed: %s", exc)
            return
        for pid, birth in known.items():
            current = processes.get(pid)
            if (current is None or current[2] != birth or current[1] == self.group_pid
                    or pid <= 1 or pid == os.getpid()):
                continue
            try:
                os.kill(pid, sig)
            except ProcessLookupError:
                pass
            except OSError as exc:
                _LOGGER.warning("MCP stdio descendant cleanup for pid %d failed: %s", pid, exc)

    def close(self) -> None:
        self._stop.set()
        self._thread.join(timeout=1)


class _MCPPosixInput:
    """Capture the server tree before the SDK closes its input stream."""

    def __init__(self, stream: Any, descendants: _MCPPosixDescendants) -> None:
        self._stream = stream
        self._descendants = descendants
        self._closed = False

    def __getattr__(self, name: str) -> Any:
        return getattr(self._stream, name)

    async def send(self, item: bytes) -> None:
        await self._stream.send(item)

    async def aclose(self) -> None:
        if not self._closed:
            self._closed = True
            self._descendants.capture()
        await self._stream.aclose()


def _signal_owned_mcp_posix_group(
    guardian_pid: int, sig: signal.Signals, report_error: Callable[[str], None],
) -> bool:
    """Signal only the still-reserved guardian group."""
    if guardian_pid <= 1 or guardian_pid == _MCP_POSIX_SCANNER_PGID:
        return False
    try:
        if os.getpgid(guardian_pid) != guardian_pid:
            report_error(f"group ownership lost before {sig.name}")
            return False
    except OSError as exc:
        report_error(f"identity before {sig.name}: {exc}")
        return False
    try:
        os.killpg(guardian_pid, sig)
    except OSError as exc:
        report_error(f"{sig.name}: {exc}")
        return not isinstance(exc, ProcessLookupError)
    return True


def _reap_mcp_posix_guardian(
    guardian: subprocess.Popen[bytes], server_name: str,
    session_closed: threading.Event,
    emergency: threading.Event | None = None,
    completed: threading.Event | None = None,
    cleanup_seconds: float = _MCP_POSIX_SESSION_CLEANUP_SECONDS,
    descendants: list[_MCPPosixDescendants] | None = None,
) -> None:
    """Reap after scan closure, with a bounded fallback for cleanup faults."""
    def reap() -> None:
        problems: list[str] = []

        try:
            deadline: float | None = None
            while True:
                if emergency is not None and emergency.is_set():
                    # The control descriptor may still be open after both a
                    # failed write and close. Signal the reserved group here.
                    if _signal_owned_mcp_posix_group(guardian.pid, signal.SIGTERM, problems.append):
                        time.sleep(_MCP_POSIX_GROUP_GRACE_SECONDS)
                        _signal_owned_mcp_posix_group(guardian.pid, signal.SIGKILL, problems.append)
                    break
                if session_closed.is_set():
                    if deadline is None:
                        deadline = time.monotonic() + cleanup_seconds
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        problems.append("guardian exceeded cleanup deadline")
                        _signal_owned_mcp_posix_group(guardian.pid, signal.SIGKILL, problems.append)
                        break
                else:
                    remaining = 0.05
                try:
                    guardian.wait(timeout=min(0.05, remaining))
                    break
                except subprocess.TimeoutExpired:
                    pass
            try:
                guardian.wait(timeout=1)
            except (OSError, subprocess.TimeoutExpired) as exc:
                problems.append(f"guardian reaping: {exc}")
        except OSError as exc:
            problems.append(f"guardian reaping: {exc}")
        finally:
            if descendants:
                descendants[0].signal(signal.SIGKILL)
                descendants[0].close()
            if guardian.stdout is not None:
                try:
                    if select.select([guardian.stdout], [], [], 0)[0]:
                        report = os.read(guardian.stdout.fileno(), 4096).decode(
                            "utf-8", errors="replace",
                        ).strip()
                        if report:
                            problems.append(report.replace("\n", "; "))
                except (OSError, ValueError) as exc:
                    problems.append(f"cleanup report: {exc}")
                guardian.stdout.close()
            if not problems and guardian.returncode != -signal.SIGKILL:
                problems.append(f"guardian exited with status {guardian.returncode}")
            if problems:
                _LOGGER.warning(
                    "MCP stdio cleanup for server %r may be incomplete; "
                    "a child may still be running (%s)", server_name, "; ".join(problems),
                )
            if completed is not None:
                completed.set()

    try:
        threading.Thread(target=reap, name="mcp-stdio-guardian-reaper", daemon=True).start()
    except (OSError, RuntimeError) as exc:
        _LOGGER.warning(
            "MCP stdio cleanup for server %r may be incomplete; "
            "a child may still be running (guardian reaper unavailable: %s)", server_name, exc,
        )


def _close_mcp_posix_control(fd: int) -> bool:
    try:
        os.close(fd)
        return True
    except OSError as exc:
        _LOGGER.debug("MCP stdio group control pipe release failed: %s", exc)
        return False


def _enable_mcp_linux_subreaper() -> None:
    # This runs only in the just-forked child, before exec. Resolve prctl in
    # the parent so the child makes no dynamic-library lookups here.
    if _MCP_LINUX_PRCTL(36, 1, 0, 0, 0) != 0:
        os._exit(127)


def _mcp_linux_perl_path_usable(path: str) -> bool:
    """Use Perl's taint-mode worker only with directories it accepts on PATH."""
    for directory in path.split(os.pathsep):
        if not os.path.isabs(directory):
            return False
        try:
            mode = os.stat(directory).st_mode
        except OSError:
            return False
        if not stat.S_ISDIR(mode) or mode & 0o022:
            return False
    return True


if sys.platform == "linux":
    import ctypes

    _MCP_LINUX_PRCTL = ctypes.CDLL(None, use_errno=True).prctl


@contextmanager
def _contained_mcp_linux_process_factory(server_name: str, server_cwd: str = "") -> Iterator[None]:
    """Run each Linux server under its own child subreaper, in *server_cwd* when set."""
    import mcp.client.stdio as mcp_stdio
    from anyio._core._eventloop import get_async_backend

    started: dict[int, Any] = {}
    original_create = mcp_stdio._create_platform_compatible_process
    original_terminate = mcp_stdio._terminate_process_tree

    async def create(
        command: str, args: list[str], env: dict[str, str] | None = None,
        errlog: Any = sys.stderr, cwd: Any = None,
    ) -> Any:
        if os.path.isabs(command) and not os.path.exists(command):
            raise FileNotFoundError(2, os.strerror(2), command)
        worker_env = os.environ if env is None else env
        path = worker_env.get("PATH", os.defpath)
        perl_path_usable = _mcp_linux_perl_path_usable(path)
        if (_MCP_LINUX_PRCTL_SYSCALL is not None
                and os.access("/usr/bin/perl", os.X_OK) and perl_path_usable):
            argv = ["/usr/bin/perl", "-T", "-e", _MCP_LINUX_PERL_WORKER, "--",
                    str(_MCP_LINUX_PRCTL_SYSCALL), command, *args]
            setup: dict[str, Any] = {}
        else:
            argv = ["/bin/bash", "-p", "-c", _MCP_LINUX_WORKER_SCRIPT,
                    "mcp-stdio-worker", command, *args]
            setup = {"preexec_fn": _enable_mcp_linux_subreaper}
        process = await get_async_backend().open_process(
            argv,
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=errlog,
            env=env, cwd=cwd if cwd is not None else (server_cwd or None), start_new_session=True,
            **setup,
        )
        started[process.pid] = process
        return process

    async def terminate(process: Any) -> None:
        if process.pid not in started:
            await original_terminate(process)
        elif process.returncode is None:
            process.terminate()
            try:
                with asyncio.timeout(_MCP_POSIX_SESSION_CLEANUP_SECONDS):
                    await process.wait()
            except TimeoutError:
                process.kill()
                await process.wait()
                _LOGGER.warning(
                    "MCP stdio cleanup for server %r may be incomplete; "
                    "a child may still be running (worker exceeded cleanup deadline)", server_name,
                )

    with _MCP_POSIX_PROCESS_FACTORY_LOCK:
        mcp_stdio._create_platform_compatible_process = create
        mcp_stdio._terminate_process_tree = terminate
        try:
            yield
        finally:
            mcp_stdio._create_platform_compatible_process = original_create
            mcp_stdio._terminate_process_tree = original_terminate
            for process in started.values():
                if process.returncode is None:
                    process.terminate()
                if process.returncode == 70:
                    _LOGGER.warning(
                        "MCP stdio cleanup for server %r may be incomplete; "
                        "a child may still be running (cleanup signal failed)", server_name,
                    )


@contextmanager
def _contained_mcp_posix_process_factory(server_name: str = "stdio server", server_cwd: str = "") -> Iterator[None]:
    """Track SDK stdio launches and end their groups on every scan exit.

    The scanner SDK starts the server without a working folder, so a
    *server_cwd* is applied here; empty keeps the inherited one.
    """
    if sys.platform == "linux":
        with _contained_mcp_linux_process_factory(server_name, server_cwd):
            yield
        return
    import mcp.client.stdio as mcp_stdio
    from anyio._core._eventloop import get_async_backend

    started_groups: dict[int, tuple[subprocess.Popen[bytes], int, threading.Event, _MCPPosixDescendants]] = {}
    notified_groups: set[int] = set()
    session_closed = threading.Event()

    def notify(pid: int) -> bool:
        group = started_groups.get(pid)
        if group is None:
            return False
        if pid not in notified_groups:
            notified_groups.add(pid)
            group[3].signal(signal.SIGTERM)
            written = False
            try:
                os.write(group[1], b"x")
                written = True
            except OSError as exc:
                _LOGGER.debug("MCP stdio group notification failed: %s", exc)
            closed = _close_mcp_posix_control(group[1])
            if not written and not closed:
                group[2].set()
        return True

    async def create(
        command: str, args: list[str], env: dict[str, str] | None = None,
        errlog: Any = sys.stderr, cwd: Any = None,
    ) -> Any:
        # The SDK reaps the server before this scope exits. A separate group
        # leader stays alive until it sends TERM and KILL, so its ID cannot
        # be recycled while either signal is pending.
        control_read, control_write = os.pipe()
        try:
            guardian = subprocess.Popen(
                [
                    "/bin/bash", "-p", "-c", _MCP_POSIX_GUARDIAN_SCRIPT,
                    "mcp-group-guardian", str(control_read), str(os.getpgrp()),
                    str(_MCP_POSIX_GROUP_GRACE_SECONDS),
                ],
                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL, pass_fds=(control_read,), process_group=0,
            )
            if (guardian.stdout is None
                    or not select.select([guardian.stdout], [], [], 1.0)[0]
                    or os.read(guardian.stdout.fileno(), 1) != b"R"):
                guardian.kill()
                guardian.wait(timeout=1)
                raise RuntimeError("MCP stdio group owner did not start")
        except BaseException:
            _close_mcp_posix_control(control_read)
            _close_mcp_posix_control(control_write)
            raise
        _close_mcp_posix_control(control_read)
        emergency = threading.Event()
        completed = threading.Event()
        tracked_descendants: list[_MCPPosixDescendants] = []
        _reap_mcp_posix_guardian(
            guardian, server_name, session_closed, emergency, completed,
            descendants=tracked_descendants,
        )
        try:
            # AnyIO's public open_process omits Python's process_group option;
            # its active backend forwards it to the same asyncio subprocess.
            process = await get_async_backend().open_process(
                [command, *args], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                env=env, stderr=errlog, cwd=cwd if cwd is not None else (server_cwd or None),
                process_group=guardian.pid,
            )
        except BaseException:
            _close_mcp_posix_control(control_write)
            emergency.set()
            if not completed.wait(_MCP_POSIX_SESSION_CLEANUP_SECONDS + 2):
                _LOGGER.warning("MCP stdio guardian for server %r did not finish failed-launch cleanup", server_name)
            raise
        try:
            descendants = _MCPPosixDescendants(process.pid, guardian.pid)
            tracked_descendants.append(descendants)
            if process.stdin is not None:
                if not hasattr(process, "_stdin"):
                    raise RuntimeError("MCP stdio process has no tracked input stream")
                process._stdin = _MCPPosixInput(process.stdin, descendants)
        except BaseException:
            _close_mcp_posix_control(control_write)
            emergency.set()
            try:
                process.kill()
            except ProcessLookupError:
                pass
            except OSError as exc:
                _LOGGER.warning("MCP stdio process cleanup failed: %s", exc)
            await process.wait()
            completed.wait(_MCP_POSIX_SESSION_CLEANUP_SECONDS + 2)
            raise
        started_groups[process.pid] = (guardian, control_write, emergency, descendants)
        return process

    async def terminate(process: Any) -> None:
        # The SDK assumes the server PID is its group ID. Here the guardian
        # owns the group, so let it perform both signals before SDK reaping.
        if not notify(process.pid):
            await original_terminate(process)

    with _MCP_POSIX_PROCESS_FACTORY_LOCK:
        original_create = mcp_stdio._create_platform_compatible_process
        original_terminate = mcp_stdio._terminate_process_tree
        mcp_stdio._create_platform_compatible_process = create
        mcp_stdio._terminate_process_tree = terminate
        try:
            yield
        finally:
            mcp_stdio._create_platform_compatible_process = original_create
            mcp_stdio._terminate_process_tree = original_terminate
            for pid in started_groups:
                notify(pid)
            session_closed.set()


def _trusted_codex_runtime_roots() -> tuple[str, ...]:
    """Return narrow native Codex runtime roots used by Codex Desktop."""
    local_app_data = os.environ.get("LOCALAPPDATA", "").strip()
    if not local_app_data:
        return ()
    return (os.path.join(local_app_data, "OpenAI", "Codex", "runtimes"),)


def _windows_path_is_within(path: str, root: str) -> bool:
    """Compare Windows paths using component and case semantics."""
    path_key = ntpath.normcase(ntpath.normpath(path))
    root_key = ntpath.normcase(ntpath.normpath(root))
    try:
        return ntpath.commonpath((path_key, root_key)) == root_key
    except ValueError:
        return False


def _is_trusted_codex_node_repl(command: str) -> bool:
    """Admit only Codex Desktop's bundled native ``node_repl.exe``.

    The executable must resolve to the documented product-specific layout
    ``runtimes/cua_node/<runtime-id>/bin/node_repl.exe`` and pass the shared
    trusted-binary file, prefix, owner, and DACL checks. No other absolute MCP
    executable is admitted by this exception.
    """
    if os.name != "nt" or not isinstance(command, str):
        return False
    raw = command.strip()
    if not raw or not ntpath.isabs(raw):
        return False
    try:
        resolved = os.path.realpath(os.path.abspath(raw))
    except (OSError, ValueError):
        return False

    for root in _trusted_codex_runtime_roots():
        try:
            resolved_root = os.path.realpath(os.path.abspath(root))
        except (OSError, ValueError):
            continue
        if not _windows_path_is_within(resolved, resolved_root):
            continue
        relative = ntpath.relpath(resolved, resolved_root)
        parts = tuple(part for part in relative.split(ntpath.sep) if part)
        if (
            len(parts) != 4
            or parts[0].lower() != "cua_node"
            or parts[1] in (".", "..")
            or parts[2].lower() != "bin"
            or parts[3].lower() != "node_repl.exe"
        ):
            continue
        from defenseclaw.inventory.agent_discovery import _is_trusted_binary_path

        return _is_trusted_binary_path(resolved)
    return False


# GAP-0385: on Windows the npx and uvx launchers are the files npx.cmd and
# uvx.exe; a command written with the extension names the same launcher and
# goes through the same trusted-path resolution as the bare name.
_WINDOWS_LAUNCHER_FILES = {"npx.cmd": "npx", "uvx.exe": "uvx"}


def _bare_stdio_launcher(cmd: str) -> str:
    """The launcher name of a bare stdio command, lower-cased: ``npx.cmd``
    and ``uvx.exe`` are ``npx`` and ``uvx`` on Windows."""
    lowered = cmd.strip().lower()
    if os.name == "nt":
        return _WINDOWS_LAUNCHER_FILES.get(lowered, lowered)
    return lowered


def _command_base_name(cmd: str) -> str:
    """The lower-cased file name of a command, without .exe or .cmd."""
    base = cmd.replace("\\", "/").rstrip("/").rsplit("/", 1)[-1].lower()
    for suffix in (".exe", ".cmd"):
        if base.endswith(suffix):
            base = base[: -len(suffix)]
    return base


def _stdio_path_command_error(cmd: str) -> str:
    """Refusal text for a stdio command given as a path (GAP-2640).

    The scanner never starts a command path, even one that ends in npx or
    uvx: it resolves only the bare launcher names from PATH. The text keeps
    "allowlisted stdio launcher" so callers that match on it still work.
    """
    base = _command_base_name(cmd)
    fix = (
        f"set the command to the bare name {base!r}"
        if base in _SAFE_STDIO_LAUNCHERS
        else "use the bare name npx or uvx, or a URL"
    )
    return (
        f"command {cmd!r} is a path, and paths are never an allowlisted stdio launcher: "
        f"the scanner starts only the bare names npx or uvx from PATH; {fix}"
    )


# The way out of a refused launcher on a device whose MCP policy an
# administrator owns: that device refuses ``defenseclaw mcp allow``.
_MANAGED_ALLOW_STEP = (
    "ask your administrator to allow that definition in the managed MCP policy (asset_policy.mcp.allowed)"
)


def _stdio_scan_command_error(command: str, args: list | None, managed: bool = False) -> str | None:
    """Return a concise refusal reason, or ``None`` for an admitted command.

    ``managed`` words the way out for a managed device (GAP-0776).
    """
    if not isinstance(command, str):
        return "command must be a string"
    cmd = command.strip()
    if not cmd:
        return "command is empty"

    argv = args or []
    if _is_trusted_codex_node_repl(cmd):
        if argv:
            return "the bundled Codex node_repl.exe must not have configured arguments"
        return None

    # Give a targeted trust-boundary error for a lookalike native executable.
    if ntpath.basename(cmd).lower() == "node_repl.exe":
        return (
            "Codex node_repl.exe is outside the trusted Codex Desktop runtime "
            "layout or failed owner/DACL validation"
        )

    # No path components — only bare launcher names. This blocks absolute and
    # relative paths on every host. GAP-2640: say that paths are refused by
    # design, so "/opt/homebrew/bin/npx" does not read as "npx is not allowed".
    if "/" in cmd or "\\" in cmd or os.sep in cmd or (os.altsep and os.altsep in cmd):
        return _stdio_path_command_error(cmd)
    if _bare_stdio_launcher(cmd) not in _SAFE_STDIO_LAUNCHERS:
        # GAP-0406: never widen what a scan starts. Name the allowlist and the
        # supported ways to add such a server instead.
        return (
            f"command {cmd!r} is not an allowlisted stdio launcher (allowed: npx, uvx): "
            "a scan starts only npm or PyPI packages through npx or uvx, never another program. "
            "Start the server with npx or uvx, serve it over HTTP and use its URL, or "
            + (
                _MANAGED_ALLOW_STEP
                if managed
                else "review it and allow that definition with 'defenseclaw mcp allow <name> --command ... --args ...'"
            )
        )

    if not isinstance(argv, (list, tuple)):
        return f"launcher {cmd!r} arguments must be a list"
    package_arg_found = False
    for arg in argv:
        if not isinstance(arg, str):
            return f"launcher {cmd!r} arguments must be strings"
        token = arg.strip()
        flag = token.split("=", 1)[0].lower()
        if flag in _FORBIDDEN_STDIO_FLAGS:
            return f"launcher {cmd!r} uses forbidden execution flag {flag!r}"
        if token and not token.startswith("-"):
            package_arg_found = True
    if not package_arg_found:
        return f"launcher {cmd!r} requires a package/server argument"
    return None


def is_safe_stdio_scan_command(command: str, args: list | None) -> bool:
    """Return True only for an allowlisted launcher or trusted Codex runtime.

    This is the single source of truth for "is it safe to spawn this
    stdio MCP server during a scan" and is shared by both the registry
    sync path (:mod:`defenseclaw.commands.cmd_registry`) and the local
    ``mcp scan`` path so the two can never drift.

    The check is a positive allowlist, not a denylist:

    * package runners must be bare names in :data:`_SAFE_STDIO_LAUNCHERS`,
      include a package/server argument, and carry no code-exec flag;
    * the sole absolute-path exception is Codex Desktop's bundled
      ``node_repl.exe`` after layout, real-path, owner, and DACL validation.
    """
    return _stdio_scan_command_error(command, args) is None


def mcp_scan_refusal(entry: Any, managed: bool = False) -> str | None:
    """Why a scan refuses to start a configured MCP server, or None.

    A URL entry is scanned over the network; a local one only through the
    launcher check above. ``mcp scan``, ``mcp list``, the upgrade notice and
    doctor all ask this one function, so they name the same servers
    (GAP-1340). ``managed`` names the administrator instead of ``mcp allow``.
    """
    command = getattr(entry, "command", "") or ""
    if not command or getattr(entry, "url", ""):
        return None
    return _stdio_scan_command_error(command, list(getattr(entry, "args", None) or []), managed)


def mcp_scannable_fix(name: str, entry: Any, connector: str = "") -> str:
    """The ``mcp set`` command that gives a refused server a definition a scan
    starts: the bare launcher when the command is a path to npx or uvx, else
    npx with its package, or the server URL (GAP-1340)."""
    import shlex

    command = (getattr(entry, "command", "") or "").strip()
    args = [str(a) for a in getattr(entry, "args", None) or []]
    base = _command_base_name(command)
    scope = f" --connector {connector}" if connector else ""
    prefix = f"defenseclaw mcp set {shlex.quote(name)}"
    if base in _SAFE_STDIO_LAUNCHERS and args and _stdio_scan_command_error(base, args) is None:
        return f"{prefix} --command {base} --args {shlex.quote(json.dumps(args))}{scope}"
    return f"{prefix} --command npx --args <package>{scope} (or --url <url>)"


def unscannable_mcp_servers(cfg: Any) -> list[dict[str, str]]:
    """The MCP servers of the configured connectors that a scan refuses to
    start, with why, what the gateway does with them and the fix.

    The upgrade notice (migration-v9.json ``unscannable_mcp``) and doctor
    list these (GAP-1340). An entry the agent does not load is left out.
    """
    try:
        connectors = [c for c in cfg.active_connectors() if c]
    except Exception:  # noqa: BLE001 - no connector configured: nothing to list
        return []
    watcher = getattr(getattr(cfg, "gateway", None), "watcher", None)
    take_action = getattr(getattr(watcher, "mcp", None), "take_action", True)
    change = (
        "a new or changed definition fails install admission and is blocked"
        if take_action
        else "a new or changed definition fails install admission and is reported, not blocked "
        "(gateway.watcher.mcp.take_action is off)"
    )
    rows: list[dict[str, str]] = []
    for connector in connectors:
        try:
            servers = cfg.mcp_servers(connector)
        except Exception:  # noqa: BLE001 - an unreadable agent config has nothing to list
            continue
        for entry in servers:
            if getattr(entry, "load_problem", "") or getattr(entry, "disabled", False):
                continue
            reason = mcp_scan_refusal(entry)
            if not reason:
                continue
            rows.append({
                "name": entry.name,
                "connector": connector,
                "command": entry.command,
                "reason": reason,
                "runtime_effect": f"still runs, without a scan (configured before the upgrade); {change}",
                "fix": mcp_scannable_fix(entry.name, entry, connector),
            })
    return rows


def _canonical_windows_file(path: str) -> str:
    """Return a canonical absolute Windows file path or an empty string."""
    try:
        resolved = os.path.realpath(os.path.abspath(path))
    except (OSError, ValueError):
        return ""
    return resolved if os.path.isfile(resolved) else ""


def _resolve_trusted_windows_launcher(
    launcher: str,
    extension: str,
    env: dict[str, str],
) -> str:
    """Resolve one native launcher without accepting PATH shadowing.

    Resolution is deliberately extension-specific. ``npx`` may only become
    ``npx.cmd`` and ``uvx`` may only become ``uvx.exe``; a same-name ``.bat``,
    PowerShell script, extensionless file, or executable of the wrong type is
    never selected. The ordinary bare-name result must identify the same file,
    otherwise an earlier PATH entry is shadowing the trusted wrapper.
    """
    path_value = env.get("PATH", "")
    expected_name = f"{launcher}{extension}"
    resolved = shutil.which(expected_name, path=path_value) if path_value else None
    if not resolved:
        raise MCPStdioLaunchError(
            f"local MCP launcher {launcher!r} was not found as native "
            f"{expected_name!r} on PATH"
        )

    canonical = _canonical_windows_file(resolved)
    if not canonical or ntpath.basename(canonical).lower() != expected_name.lower():
        raise MCPStdioLaunchError(
            f"local MCP launcher {launcher!r} resolved to an unsupported Windows wrapper"
        )

    bare = shutil.which(launcher, path=path_value)
    if bare:
        bare_canonical = _canonical_windows_file(bare)
        if not bare_canonical or ntpath.normcase(bare_canonical) != ntpath.normcase(canonical):
            raise MCPStdioLaunchError(
                f"local MCP launcher {launcher!r} is shadowed by an unsupported "
                "or different executable earlier on PATH"
            )

    from defenseclaw.inventory.agent_discovery import _is_trusted_binary_path

    if not _is_trusted_binary_path(canonical) and not _admin_only_program_files_launcher(canonical):
        # GAP-0385: name the file and the way to trust its folder. GAP-0779:
        # trusted-paths is a per-user command, refused on a managed computer.
        folder = ntpath.dirname(canonical)
        raise MCPStdioLaunchError(
            f"local MCP launcher {launcher!r} resolved to an untrusted Windows path "
            f"or failed owner/DACL validation: {canonical}. A scan starts a launcher only from "
            f"a folder that only administrators can change: install it for all users under "
            f"Program Files (on a managed computer, the administrator does this), or, on a "
            f"per-user install where only administrators can change that folder, trust it with: "
            f"defenseclaw setup trusted-paths add \"{folder}\""
        )
    return canonical


# FOLDERID_ProgramFiles and FOLDERID_ProgramFilesX86.
_WINDOWS_PROGRAM_FILES_FOLDER_IDS = (
    "905e63b6-c1bf-494e-b29c-65b732d3d21a",
    "7c5a40ef-a0fb-4bfc-874a-c0f2e0b9fa8e",
)


def _windows_program_files_roots() -> tuple[str, ...]:
    """Program Files folders, from the Known Folder API, not the environment."""
    from defenseclaw.inventory import agent_discovery

    roots: list[str] = []
    for folder_id in _WINDOWS_PROGRAM_FILES_FOLDER_IDS:
        root = agent_discovery._windows_current_user_known_folder(folder_id)
        if root and root not in roots:
            roots.append(root)
    return tuple(roots)


def _admin_only_program_files_launcher(canonical: str) -> bool:
    """Whether a launcher is installed for all users under Program Files.

    The scanner runtime of a managed Windows computer runs with an allowlisted
    environment that has no ProgramFiles variable and no per-user trusted
    paths, so npx.cmd in C:\\Program Files\\nodejs matched no trusted prefix
    and every npx or uvx server failed closed (GAP-0779). Only administrators
    can change Program Files; the owner and DACL of the file and of every
    folder up to it are still checked.
    """
    from defenseclaw.inventory import agent_discovery

    return any(
        agent_discovery._path_is_within(canonical, root)
        and agent_discovery._windows_acl_chain_is_safe(canonical, root)
        for root in _windows_program_files_roots()
    )


def _trusted_windows_command_processor(env: dict[str, str]) -> str:
    """Resolve the native System32 command processor used only for npx.cmd."""
    system_root = env.get("SYSTEMROOT", "") or env.get("WINDIR", "")
    candidate = (
        os.path.join(system_root, "System32", "cmd.exe") if system_root else ""
    )
    canonical = _canonical_windows_file(candidate) if candidate else ""

    from defenseclaw.inventory.agent_discovery import _is_trusted_binary_path

    if (
        not canonical
        or ntpath.basename(canonical).lower() != "cmd.exe"
        or not _is_trusted_binary_path(canonical)
    ):
        raise MCPStdioLaunchError(
            "trusted Windows command processor was not found or failed owner/DACL validation"
        )
    return canonical


def _validate_windows_npx_arguments(npx_path: str, args: list[str]) -> None:
    """Reject input that cmd.exe could reinterpret during the npx.cmd hop."""
    for value in (npx_path, *args):
        if any(char in _WINDOWS_CMD_METACHARACTERS for char in value):
            raise MCPStdioLaunchError(
                "local MCP launcher 'npx' argument contains a Windows command "
                "metacharacter that cannot be passed safely through npx.cmd"
            )


def _embeddable_interpreter_dir() -> str:
    """Folder of this interpreter when it is an embeddable CPython, else "".

    An embeddable CPython has a ``python*._pth`` file beside it; the managed
    Windows scanner runtime is one.
    """
    folder = os.path.dirname(os.path.abspath(sys.executable)) if sys.executable else ""
    try:
        names = os.listdir(folder) if folder else []
    except OSError:
        return ""
    if any(name.lower().startswith("python") and name.lower().endswith("._pth") for name in names):
        return folder
    return ""


def _without_scanner_interpreter_on_path(env: dict[str, str]) -> dict[str, str]:
    """Drop an embeddable scanner interpreter from a launcher's PATH (GAP-0915).

    The managed Windows scanner runtime runs an embeddable CPython and puts
    its folder first on PATH. uvx took that interpreter for the server's
    environment, which an embeddable CPython cannot host: the server crashed
    (0xC0000005) before initialize, printed nothing, and every uvx server was
    blocked as not scanned. Without it uvx uses a Python installed for all
    users, or its own.
    """
    folder = _embeddable_interpreter_dir()
    path = env.get("PATH", "")
    if not folder or not path:
        return env
    own = ntpath.normcase(ntpath.normpath(folder))
    kept = [
        item for item in path.split(";")
        if item.strip() and ntpath.normcase(ntpath.normpath(item.strip().strip('"'))) != own
    ]
    return {**env, "PATH": ";".join(kept)}


def _windows_stdio_launch_plan(entry: MCPServerEntry) -> _StdioLaunchPlan:
    """Resolve a Windows stdio definition to a trusted, injection-safe argv."""
    env = _without_scanner_interpreter_on_path(_safe_subprocess_env(entry.env))
    args = list(entry.args or [])
    command = (entry.command or "").strip()
    lowered = _bare_stdio_launcher(command)

    if _is_trusted_codex_node_repl(command):
        resolved = _canonical_windows_file(command)
        return _StdioLaunchPlan(resolved, tuple(args), env, "node_repl.exe")

    if lowered == "uvx":
        uvx = _resolve_trusted_windows_launcher("uvx", ".exe", env)
        return _StdioLaunchPlan(uvx, tuple(args), env, "uvx")

    if lowered == "npx":
        npx = _resolve_trusted_windows_launcher("npx", ".cmd", env)
        _validate_windows_npx_arguments(npx, args)
        command_processor = _trusted_windows_command_processor(env)
        # CreateProcess cannot safely execute a batch wrapper as a native image.
        # Pass each token separately so Python's Windows argv quoting handles
        # spaces, while the metacharacter gate above prevents cmd.exe from
        # reinterpreting user-controlled tokens. ``call`` is required for a
        # quoted .cmd path followed by arguments; /d and /v:off disable AutoRun
        # and delayed expansion.
        wrapper_args = (
            "/d",
            "/s",
            "/v:off",
            "/c",
            "call",
            npx,
            *args,
        )
        return _StdioLaunchPlan(command_processor, wrapper_args, env, "npx")

    raise MCPStdioLaunchError(
        f"local MCP command {command!r} has no supported Windows launch plan"
    )


def _as_user_relay_plan(entry: MCPServerEntry, relay: tuple[str, ...]) -> _StdioLaunchPlan:
    """The launch plan of an enrolled user's server on managed Windows (#1164).

    The scanner keeps running as the gateway; only the server runs as its
    user. The runtime starts the gateway's relay, which asks the hook
    enumerator to start the definition it published for that user, in a
    folder and with a launcher it resolves as the user. The launcher rules
    still apply to the real definition first: mcp_scan_refusal has passed,
    and only npx and uvx start this way.
    """
    command = (entry.command or "").strip()
    launcher = _bare_stdio_launcher(command)
    if launcher not in _SAFE_STDIO_LAUNCHERS:
        raise MCPStdioLaunchError(
            f"local MCP command {command!r} of an enrolled user starts only through npx or uvx"
        )
    if launcher == "npx":
        _validate_windows_npx_arguments("npx", list(entry.args or []))
    executable = relay[0] if relay else ""
    if not executable or not os.path.isabs(executable) or not os.path.isfile(executable):
        raise MCPStdioLaunchError("the MCP as-user relay is not an installed executable")
    env = {
        key: value
        for key in ("SYSTEMROOT", "WINDIR")
        if (value := os.environ.get(key, ""))
    }
    return _StdioLaunchPlan(executable, tuple(relay[1:]), env, launcher, relay=True)


def _exception_leaves(exc: BaseException) -> Iterator[BaseException]:
    """Yield leaf exceptions without depending on ExceptionGroup on Python 3.10."""
    children = getattr(exc, "exceptions", None)
    if isinstance(children, (list, tuple)):
        for child in children:
            if isinstance(child, BaseException):
                yield from _exception_leaves(child)
        return
    yield exc


def _protocol_error_was_logged(errors: list[tuple[str, str]]) -> bool:
    return any(
        "parse jsonrpc" in message.lower()
        or "invalid json" in message.lower()
        or "validation error" in message.lower()
        for _name, message in errors
    )


def _os_error_text(leaves: list[BaseException]) -> str:
    """The first OS error as Windows reported it: its type, code and system
    message, never a path (GAP-0114: "startup failed" alone did not say
    which call failed or why)."""
    for item in leaves:
        if not isinstance(item, OSError) or isinstance(item, ConnectionError):
            continue
        code = getattr(item, "winerror", None) or item.errno
        message = (item.strerror or "").strip()
        parts = [type(item).__name__]
        if code:
            parts.append(f"{'WinError' if getattr(item, 'winerror', None) else 'errno'} {code}")
        text = " ".join(parts)
        if message:
            text += ": " + message[:160]
        return f" ({text})"
    return ""


def _exit_code_text(code: int) -> str:
    """An exit code as Windows reports it: NTSTATUS values in hex."""
    unsigned = code & 0xFFFFFFFF
    return f"0x{unsigned:08X}" if unsigned >= 0xC0000000 else str(code)


def _classify_windows_stdio_error(
    exc: BaseException,
    plan: _StdioLaunchPlan,
    errors: list[tuple[str, str]],
    stderr_size: int,
    timeout_seconds: float,
    exit_code: int | None = None,
) -> MCPStdioLaunchError:
    """Translate dependency exceptions into stable, secret-safe boundaries.

    The launcher's exit code is named when it is known: a server that crashed
    before initialize printed nothing, and the error said only that it
    exited (GAP-0915). Its stderr is never part of the error text; the last
    lines go to this process's stderr (_echo_server_stderr_tail), which the
    gateway keeps with the failed scan.
    """
    leaves = list(_exception_leaves(exc))
    leaf_text = " ".join(str(item).lower() for item in leaves)
    stderr_note = (
        "; the launcher's last stderr lines are printed above"
        if stderr_size
        else ""
    )
    exited = "exited" if exit_code is None else f"exited with code {_exit_code_text(exit_code)}"

    if _protocol_error_was_logged(errors) or any(
        type(item).__name__ in {"JSONDecodeError", "ValidationError"}
        for item in leaves
    ):
        return MCPStdioLaunchError(
            f"MCP stdio protocol failure for launcher {plan.launcher!r} during "
            f"initialize/initialized/tools/list{stderr_note}"
        )
    if any(isinstance(item, TimeoutError) for item in leaves):
        return MCPStdioLaunchError(
            f"MCP stdio timeout for launcher {plan.launcher!r}: the server did not "
            "complete initialize/initialized/tools/list within "
            f"{timeout_seconds:g} seconds{stderr_note}"
        )
    if any(
        token in leaf_text
        for token in ("connection closed", "endofstream", "brokenresource")
    ):
        return MCPStdioLaunchError(
            f"MCP stdio launcher {plan.launcher!r} {exited} before completing "
            f"initialize/initialized/tools/list{stderr_note}"
        )
    # ``ConnectionError`` derives from ``OSError``. Check early-exit signals
    # first so the MCP library's canonical closed-stream exception is not
    # mislabeled as a CreateProcess/startup failure.
    if any(isinstance(item, OSError) for item in leaves):
        if plan.relay:
            stage = "MCP as-user relay"
        else:
            stage = "Windows npx wrapper" if plan.launcher == "npx" else "launcher"
        return MCPStdioLaunchError(
            f"{stage} startup failed for MCP stdio launcher {plan.launcher!r}"
            f"{_os_error_text(leaves)}{stderr_note}"
        )
    return MCPStdioLaunchError(
        f"MCP stdio protocol failure for launcher {plan.launcher!r} during "
        f"initialize/initialized/tools/list{stderr_note}"
    )


def _echo_server_stderr_tail(errlog: Any, launcher: str, max_lines: int = 8) -> None:
    """Print the last stderr lines of a server that failed to start (GAP-0385).

    On Linux and macOS the server's stderr reaches the terminal directly; on
    Windows it goes to a temporary file, so a missing folder or an unknown
    package showed only "exited before completing initialize". The lines go
    to this process's stderr, not into the error text, which is stored with
    the scan result and sent to the audit sinks.
    """
    try:
        errlog.flush()
        raw = errlog.buffer
        raw.seek(0, os.SEEK_END)
        end = raw.tell()
        raw.seek(max(0, end - 4096))
        lines = [line.rstrip() for line in raw.read(4096).decode("utf-8", "replace").splitlines() if line.strip()]
    except (OSError, ValueError):
        return
    for line in lines[-max_lines:]:
        print(f"[{launcher} stderr] {line[:300]}", file=sys.stderr)


async def _scan_windows_stdio_tools(
    scanner: object,
    plan: _StdioLaunchPlan,
    analyzers: list | None,
    *,
    timeout_seconds: float = _STDIO_SCAN_TIMEOUT_SECONDS,
) -> tuple[list[object], int]:
    """Run one same-task MCP session, returning SDK results and stderr size."""
    import anyio
    from mcp import StdioServerParameters
    from mcp.client.session import ClientSession
    from mcp.client.stdio import stdio_client

    selected = analyzers
    if selected is None:
        # Preserve the scanner's stdio default exactly (4.3 through 4.8). Its remote
        # ``DEFAULT_ANALYZERS`` omits LLM, while ``scan_stdio_server_tools``
        # explicitly defaults to API + YARA + LLM.
        from mcpscanner.core.models import AnalyzerEnum

        selected = [AnalyzerEnum.API, AnalyzerEnum.YARA, AnalyzerEnum.LLM]
    validate = getattr(scanner, "_validate_analyzer_requirements", None)
    analyze = getattr(scanner, "_analyze_tool", None)
    if not callable(validate) or not callable(analyze):
        raise MCPStdioLaunchError(
            "installed cisco-ai-mcp-scanner is incompatible with the Windows stdio adapter"
        )
    validate(selected)

    stderr_size = 0
    started: list[object] = []
    try:
        errlog_file = tempfile.TemporaryFile(mode="w+", encoding="utf-8", errors="replace")
    except OSError as exc:
        # GAP-0114: no writable temporary folder; the server never started.
        raise MCPStdioLaunchError(
            "the scanner has no writable temporary folder for the MCP server's stderr, "
            f"so the server was not started{_os_error_text([exc])}"
        ) from exc
    with errlog_file as errlog:
        try:
            with anyio.fail_after(timeout_seconds):
                params = StdioServerParameters(
                    command=plan.command,
                    args=list(plan.args),
                    env=plan.env,
                    cwd=plan.cwd,
                )
                # Keep transport, session, and all protocol messages in this
                # task. The child remains attached through tools/list and the
                # official context manager owns process-tree cleanup.
                _trace_windows_stdio_lifecycle("transport-opening", launcher=plan.launcher)
                with _contained_mcp_windows_process_factory(started):
                    async with stdio_client(params, errlog=errlog) as (read, write):
                        _trace_windows_stdio_lifecycle("transport-opened", launcher=plan.launcher)
                        async with ClientSession(read, write) as session:
                            _trace_windows_stdio_lifecycle("initialize-sent", launcher=plan.launcher)
                            await session.initialize()
                            _trace_windows_stdio_lifecycle(
                                "initialize-responded-initialized-sent",
                                launcher=plan.launcher,
                            )
                            _trace_windows_stdio_lifecycle("tools-list-sent", launcher=plan.launcher)
                            tool_list = await session.list_tools()
                            _trace_windows_stdio_lifecycle(
                                "tools-list-responded",
                                launcher=plan.launcher,
                                tool_count=len(tool_list.tools),
                            )
                        _trace_windows_stdio_lifecycle("session-closed", launcher=plan.launcher)
                _trace_windows_stdio_lifecycle("transport-closed", launcher=plan.launcher)
            errlog.flush()
            stderr_size = errlog.tell()
        except BaseException as exc:
            _trace_windows_stdio_lifecycle("session-failed", launcher=plan.launcher)
            errlog.flush()
            stderr_size = errlog.tell()
            setattr(exc, "_defenseclaw_stderr_size", stderr_size)
            if started:
                setattr(exc, "_defenseclaw_exit_code", getattr(started[-1], "returncode", None))
            _echo_server_stderr_tail(errlog, plan.launcher)
            raise

    _trace_windows_stdio_lifecycle(
        "analyzer-handoff",
        launcher=plan.launcher,
        tool_count=len(tool_list.tools),
    )
    results = await asyncio.gather(
        *(analyze(tool, selected) for tool in tool_list.tools)
    )
    _trace_windows_stdio_lifecycle(
        "analyzer-completed",
        launcher=plan.launcher,
        tool_count=len(results),
    )
    return list(results), stderr_size


def _inspect_to_llm(il: InspectLLMConfig) -> LLMConfig:
    """Translate a legacy ``InspectLLMConfig`` into the unified
    :class:`LLMConfig` shape so we can drive the shared helpers. Used
    only on the back-compat path — real call sites should pass an
    already-resolved ``LLMConfig`` via ``llm=``.
    """
    return LLMConfig(
        model=il.model,
        provider=il.provider,
        api_key=il.api_key,
        api_key_env=il.api_key_env,
        base_url=il.base_url,
        timeout=il.timeout,
        max_retries=il.max_retries,
    )


# botocore's instance-role, ECS and EKS Pod Identity credential providers
# (GAP-2604). The Bedrock analyzer needs them to sign its requests.
_AWS_CREDENTIAL_ENDPOINT_HOSTS = (
    "169.254.169.254",
    "fd00:ec2::254",
    "169.254.170.2",
    "169.254.170.23",
    "fd00:ec2::23",
)


def _bedrock_runtime_hosts(region: str) -> tuple[str, ...]:
    """Bedrock runtime and STS hosts LiteLLM signs requests against.

    A VPC interface endpoint answers these names with private addresses, so
    the public-IP policy alone would refuse the configured provider (GAP-2604).
    """
    region = (region or "").strip().lower()
    if not region or not all(c.isalnum() or c == "-" for c in region):
        return ()
    return (
        f"bedrock-runtime.{region}.amazonaws.com",
        f"bedrock-runtime-fips.{region}.amazonaws.com",
        f"sts.{region}.amazonaws.com",
        "sts.amazonaws.com",
    )


def _bedrock_region(llm: LLMConfig) -> str:
    """The Bedrock region set on the LLM config, or "" (the SDK's env default)."""
    bedrock_region = llm.bedrock.region if llm.bedrock is not None else ""
    return (bedrock_region or llm.region or "").strip()


def _llm_uses_aws_credentials(llm: LLMConfig) -> bool:
    provider = (llm.provider or "").strip().lower()
    return provider in ("bedrock", "amazon-bedrock") or litellm_model(
        llm
    ).lower().startswith("bedrock/")


def _scope_network_analyzer_dns(
    scanner: object,
    *,
    api_endpoint: str,
    llm_base_url: str,
    llm_uses_local_default: bool,
    llm_uses_aws_credentials: bool = False,
    llm_aws_region: str = "",
) -> None:
    """Keep analyzer traffic separate without allowing private redirects.

    A Bedrock LLM analyzer may also reach the AWS credential endpoints, so
    instance-role, ECS and EKS credentials work during a pinned scan, and the
    Bedrock runtime and STS hosts of ``llm_aws_region``, which a VPC
    interface endpoint resolves to private addresses.
    """
    endpoint_by_analyzer = {
        "_api_analyzer": api_endpoint,
        "_llm_analyzer": llm_base_url,
    }
    for attr_name, endpoint in endpoint_by_analyzer.items():
        analyzer = getattr(scanner, attr_name, None)
        analyze = getattr(analyzer, "analyze", None)
        if not callable(analyze):
            continue

        try:
            endpoint_host = urlparse(endpoint).hostname if endpoint else None
        except ValueError:
            endpoint_host = None
        loopback_only_hosts: tuple[str, ...] = ()
        if endpoint_host:
            trusted_hosts = (endpoint_host,)
        elif attr_name == "_llm_analyzer" and llm_uses_local_default:
            # LiteLLM's built-in local-provider endpoints use these spellings
            # when no explicit base URL is configured. Require their answers
            # to remain loopback; redirects and unrelated private names still
            # pass through analyzer_dns_resolution's public-IP policy.
            trusted_hosts = ()
            loopback_only_hosts = ("localhost", "127.0.0.1", "::1")
        else:
            trusted_hosts = ()
        if attr_name == "_llm_analyzer" and llm_uses_aws_credentials:
            trusted_hosts = (
                *trusted_hosts,
                *_AWS_CREDENTIAL_ENDPOINT_HOSTS,
                *_bedrock_runtime_hosts(llm_aws_region),
            )

        async def run_analyzer(
            *args,
            _analyze=analyze,
            _trusted_hosts=trusted_hosts,
            _loopback_only_hosts=loopback_only_hosts,
            **kwargs,
        ):
            with analyzer_dns_resolution(
                *_trusted_hosts,
                loopback_only_hosts=_loopback_only_hosts,
            ):
                return await _analyze(*args, **kwargs)

        analyzer.analyze = run_analyzer


async def _run_with_pinned_dns(make_scan: Callable[[], Awaitable[_T]]) -> _T:
    async with pinned_async_getaddrinfo():
        return await make_scan()


def _safe_inventory_tool_names(results: object) -> tuple[list[str], bool]:
    """Keep only bounded, single-component names from tools/list results."""
    names: list[str] = []
    seen: set[str] = set()
    partial = False
    for result in results:
        name = getattr(result, "tool_name", None)
        if not isinstance(name, str) or not name or len(name.encode("utf-8")) > 256:
            partial = True
            continue
        if name != name.strip() or any(ord(ch) < 32 or ord(ch) == 127 or ch in "/\\" for ch in name):
            partial = True
            continue
        if name not in seen:
            if len(names) >= 256:
                partial = True
                break
            seen.add(name)
            names.append(name)
    return names, partial


class MCPScannerWrapper:
    """Wraps the cisco-ai-mcp-scanner SDK.

    The wrapper accepts EITHER a legacy :class:`InspectLLMConfig` (the
    v<5 shape, still used by older tests) OR a unified
    :class:`LLMConfig` via ``llm=``. When both are supplied the
    ``llm=`` argument wins. Internally everything is driven through
    :class:`LLMConfig` and the shared
    :mod:`defenseclaw.scanner._llm_env` helpers so the mcp-scanner
    sees the same env var injection as every other scanner.
    """

    def __init__(
        self,
        config: MCPScannerConfig,
        inspect_llm: InspectLLMConfig | None = None,
        cisco_ai_defense: CiscoAIDefenseConfig | None = None,
        *,
        llm: LLMConfig | None = None,
        secure_client: bool = False,
    ) -> None:
        self.config = config
        self.secure_client = secure_client
        self.inspect_llm = inspect_llm or InspectLLMConfig()
        self.cisco_ai_defense = cisco_ai_defense or CiscoAIDefenseConfig()
        # ``_llm`` is the canonical internal view. Prefer the explicit
        # ``llm=`` arg; fall back to inspect_llm's translated shape.
        self._llm: LLMConfig = llm if llm is not None else _inspect_to_llm(self.inspect_llm)
        # Folder a local stdio server starts in. The managed Windows scanner
        # runtime sets it to the folder the gateway checked (GAP-1317), and
        # ``mcp scan --entry-stdin`` to the entry's; otherwise the server
        # starts in this process's folder.
        self.stdio_cwd = ""
        # Command the managed Windows scanner runtime starts in place of an
        # enrolled user's server: the gateway's relay, which the hook
        # enumerator answers by starting the server as that user (#1164).
        # Empty everywhere else.
        self.stdio_relay: tuple[str, ...] = ()

    def name(self) -> str:
        return "mcp-scanner"

    def _inject_env(self) -> None:
        """Inject LLM API key into provider-specific env var(s).

        Delegates to the shared helper so every LiteLLM-backed scanner
        picks the same env vars. Non-overwriting by default — if the
        operator has already set ``OPENAI_API_KEY``/etc., we respect
        it. Local providers (ollama/vllm) are auto-skipped.
        """
        inject_llm_env(self._llm)

    def scan(
        self,
        target: str,
        server_entry: MCPServerEntry | None = None,
        *,
        allow_private: bool = False,
    ) -> ScanResult:
        import time
        import warnings

        warnings.filterwarnings("ignore", message="Pydantic serializer warnings")

        llm = self._llm
        aid = self.cisco_ai_defense

        # when scanning a LOCAL stdio MCP
        # server we MUST NOT inject the operator's LLM API key into
        # os.environ — the mcp-scanner SDK spawns the MCP subprocess
        # with the parent process's full environment, so any env var
        # we set here (OPENAI_API_KEY, ANTHROPIC_API_KEY,
        # GOOGLE_API_KEY, …) leaks to the very server we're about to
        # scan. The SDK accepts the key via MCPConfig.llm_provider_api_key
        # below, so the LLM analyzer keeps working without env
        # injection. Remote scans don't spawn a child process and
        # need the env injection to keep parity with other scanners.
        is_local = (
            server_entry is not None
            and server_entry.command
            and not server_entry.url
        )

        # Fail closed BEFORE any subprocess spawn / network call. A
        # local stdio scan must only launch an allowlisted package
        # runner (never an arbitrary binary / shell), and a remote scan
        # must pass the central SSRF guard (http/https only; private,
        # loopback, link-local and CGNAT blocked unless the operator
        # explicitly opts in with allow_private).
        if is_local:
            command_error = mcp_scan_refusal(server_entry)
            if command_error:
                raise ValueError(
                    f"refusing to scan local MCP server {server_entry.name!r}: "
                    f"{command_error}"
                )

        # Import only after local command validation so malformed stdio
        # entries fail concisely without entering the SDK, while preserving
        # the established dependency error order for remote scans.
        try:
            from mcpscanner import Config as MCPConfig
            from mcpscanner import Scanner as MCPSDKScanner
            from mcpscanner.core.models import AnalyzerEnum
        except ImportError as exc:
            if sys.version_info < (3, 11):
                print(
                    "error: MCP scanning requires Python 3.11 or newer; "
                    "this runtime uses Python "
                    f"{sys.version_info.major}.{sys.version_info.minor}.",
                    file=sys.stderr,
                )
            else:
                print(mcp_scanner_import_error(exc), file=sys.stderr)
            raise SystemExit(1)

        pinned_target: tuple[str, str, int] | None = None
        if not is_local:
            try:
                # F-0344: resolve-and-pin (not just validate). The MCP
                # scanner SDK connects with async httpx, which re-resolves
                # the hostname at dial time — a DNS rebind between this
                # check and that connect would defeat a validate-only
                # guard. We capture the vetted IP here and pin the SDK's
                # resolver to it for the duration of the remote scan.
                ip, host, port = resolve_and_pin(target, allow_private=allow_private)
                pinned_target = (host, port, ip)
            except SSRFUnresolvableError as exc:
                # DNS gave no address to vet or pin. The scan has no verdict;
                # mcp set and the watcher apply unverified_server to it.
                raise RuntimeError(f"MCP URL {target!r} could not be scanned: {exc}") from exc
            except SSRFError as exc:
                raise ValueError(
                    f"refusing to scan MCP URL {target!r}: {exc}"
                ) from exc

        if not is_local:
            self._inject_env()
        drop_unsupported_litellm_params()
        _omit_refused_temperature()

        # ``llm_model`` must be LiteLLM-shaped (``provider/model``) —
        # the mcp-scanner SDK passes it straight through to LiteLLM.
        # ``litellm_model()`` stitches bare ``llm.model`` + ``llm.provider``
        # when needed, otherwise uses the already-prefixed string.
        #
        # ``llm_base_url`` is forwarded verbatim. The mcp-scanner SDK
        # only adds ``api_base`` to the LiteLLM request when this value
        # is truthy (mcpscanner/core/analyzers/llm_analyzer.py),
        # otherwise LiteLLM's own provider-default discovery handles
        # routing — which works for Bedrock, Gemini, Vertex, Azure,
        # Groq, Mistral, DeepSeek, OpenRouter, etc. So an empty string
        # is the correct default; operators who need a custom endpoint
        # set ``llm.base_url`` (or ``scanners.mcp_scanner.llm.base_url``)
        # explicitly.
        llm_api_key = llm.resolved_api_key()
        # The upstream SDK requires a non-empty key even for local
        # OpenAI-compatible providers that do not authenticate. Supply a
        # non-secret sentinel only for those loopback/local providers so an
        # otherwise usable Ollama/vLLM scan is not disabled by SDK validation.
        if not llm_api_key and llm.is_local_provider():
            llm_api_key = "local-no-key"

        sdk_config = MCPConfig(
            api_key=aid.resolved_api_key(),
            endpoint_url=aid.endpoint,
            llm_provider_api_key=llm_api_key,
            llm_model=litellm_model(llm),
            llm_base_url=llm.request_base_url(),
            llm_timeout=llm.effective_timeout(),
            llm_max_retries=llm.effective_max_retries(),
            # The SDK otherwise uses AWS_REGION or us-east-1, not the
            # configured Bedrock region (GAP-2604).
            aws_region_name=_bedrock_region(llm) or None,
        )

        analyzers = self._parse_analyzers(AnalyzerEnum)
        supplemental_analyzers: list[object] = []
        if analyzers is None or AnalyzerEnum.YARA in analyzers:
            try:
                from mcpscanner.core.analyzers.yara_analyzer import YaraAnalyzer
            except ImportError:
                print(
                    "warning: MCP Scanner does not expose its YARA analyzer; "
                    "continuing with upstream YARA rules",
                    file=sys.stderr,
                )
            else:
                supplemental_analyzers = _supplemental_yara_analyzers(YaraAnalyzer, getattr(self.config, "yara", None))
        _accept_legacy_http_version_rejection(MCPSDKScanner)
        scanner = MCPSDKScanner(
            sdk_config,
            custom_analyzers=supplemental_analyzers,
        )
        _scope_network_analyzer_dns(
            scanner,
            api_endpoint=aid.endpoint,
            llm_base_url=llm.base_url,
            llm_uses_local_default=llm.is_local_provider(),
            llm_uses_aws_credentials=_llm_uses_aws_credentials(llm),
            llm_aws_region=getattr(sdk_config, "aws_region_name", "") or "",
        )
        # LiteLLM prints "Give Feedback / Get Help" banners on each failed
        # call; the scan reports one warning line instead (GAP-2604).
        try:
            import litellm

            litellm.suppress_debug_info = True
        except ImportError:
            pass
        self._llm_skipped = ""
        self._advertised_tool_names: list[str] = []
        self._advertised_tool_names_partial = False
        start = time.monotonic()

        # Settings come from config (sdk_config above); inherited
        # MCP_SCANNER_* / SKILL_SCANNER_* / VIRUSTOTAL_* / AI_DEFENSE_*
        # shell variables never reach the SDK or a scanned stdio server.
        with settings.scanner_env({}, secure_client=self.secure_client):
            if is_local:
                all_findings = self._scan_local(scanner, server_entry, analyzers)
            elif pinned_target is not None:
                # Pin the SDK's DNS resolution to the IP we vetted above so a
                # rebind cannot redirect the connect to an internal address.
                host, port, ip = pinned_target
                with pinned_getaddrinfo(host, port, ip):
                    all_findings = self._scan_remote(scanner, target, analyzers)
            else:
                all_findings = self._scan_remote(scanner, target, analyzers)

        elapsed = time.monotonic() - start
        result = self._convert(all_findings, target, elapsed)
        result.advertised_tools = list(self._advertised_tool_names)
        result.advertised_tools_partial = self._advertised_tool_names_partial
        if self._llm_skipped:
            result.notes.append(self._llm_skipped)
        return result

    def _parse_analyzers(self, analyzer_enum_cls: type) -> list | None:
        """Resolve configured analyzer names into SDK enum values.

        ``auto`` (also ``""`` and an empty list) is readiness-driven: YARA
        always, plus the LLM analyzer when a model and its authentication are
        available, so a missing optional credential never fails the scan.
        An explicit list is honoured as given; ``auto`` inside a list stands
        for YARA (:func:`settings.normalize_mcp_analyzers`), so the
        ``auto,llm`` the v8 setup wizard wrote no longer drops YARA.
        """
        cfg = self.config
        analyzer_map = {e.value: e for e in analyzer_enum_cls}
        names = settings.normalize_mcp_analyzers(cfg.analyzers)
        if not names:
            return self._auto_analyzers(analyzer_map)

        valid_names = sorted(analyzer_map.keys())
        analyzers = []
        for name in names:
            if name in analyzer_map:
                analyzers.append(analyzer_map[name])
            else:
                print(
                    f"warning: unknown analyzer {name!r}, valid options: {', '.join(valid_names)}",
                    file=sys.stderr,
                )
        if not analyzers:
            print(
                f"warning: no valid analyzers in {cfg.analyzers!r}; using the auto set",
                file=sys.stderr,
            )
            return self._auto_analyzers(analyzer_map)
        return analyzers

    def _auto_analyzers(self, analyzer_map: dict) -> list | None:
        """Model-driven analyzer set for the ``"auto"`` default.

        YARA always runs — it needs no model and no network. The LLM
        analyzer is added only when the resolved LLM carries a model and can
        authenticate. A configured cloud model with a missing key degrades to
        YARA with a warning instead of turning an optional analyzer into a
        fatal scan error.
        """
        selected: list = []
        yara = analyzer_map.get("yara")
        if yara is not None:
            selected.append(yara)
        model = litellm_model(self._llm)
        if model and llm_analyzer_ready(self._llm, model=model):
            llm_analyzer = analyzer_map.get("llm")
            if llm_analyzer is not None:
                selected.append(llm_analyzer)
        elif model:
            key_name = self._llm.api_key_env or "DEFENSECLAW_LLM_KEY"
            print(
                "warning: LLM analyzer skipped: "
                f"{key_name} is not configured; continuing with local analyzers",
                file=sys.stderr,
            )
        # If the SDK enum exposes neither name, defer to its own default
        # (None = all) rather than handing it an empty list.
        return selected or None

    def _scan_local(self, scanner: object, entry: MCPServerEntry,
                    analyzers: list | None) -> list[object]:
        """Scan local stdio with the platform-appropriate SDK adapter."""

        if os.name == "nt":
            if self.stdio_relay:
                plan = _as_user_relay_plan(entry, self.stdio_relay)
            else:
                plan = _windows_stdio_launch_plan(entry)
                if self.stdio_cwd:
                    plan = replace(plan, cwd=self.stdio_cwd)
            errors: list[tuple[str, str]] = []
            try:
                with _capture_sdk_error_logs(errors):
                    results, _stderr_size = asyncio.run(
                        _scan_windows_stdio_tools(scanner, plan, analyzers)
                    )
            except (KeyboardInterrupt, SystemExit):
                raise
            except asyncio.CancelledError:
                raise
            except MCPStdioLaunchError:
                raise
            except BaseException as exc:
                stderr_size = int(
                    getattr(exc, "_defenseclaw_stderr_size", 0) or 0
                )
                raise _classify_windows_stdio_error(
                    exc,
                    plan,
                    errors,
                    stderr_size,
                    _STDIO_SCAN_TIMEOUT_SECONDS,
                    getattr(exc, "_defenseclaw_exit_code", None),
                ) from exc
            _raise_if_analysis_incomplete(entry.name, errors, results, scanner)
            llm_errors = [
                m for (name, m) in errors
                if self._is_llm_error(name, m)
            ]
            if llm_errors:
                self._warn_llm_skipped(entry.name, llm_errors[0])

            all_findings: list[object] = []
            self._advertised_tool_names, self._advertised_tool_names_partial = _safe_inventory_tool_names(results)
            for tool_result in results:
                entity_name = getattr(tool_result, "tool_name", "")
                for finding in _extract_findings(tool_result):
                    finding._entity_name = entity_name
                    finding._entity_type = "tool"
                    all_findings.append(finding)
            return all_findings

        server_def: dict = {"command": entry.command}
        if entry.args:
            server_def["args"] = entry.args
        # ALWAYS hand the spawned MCP
        # subprocess an explicit, scrubbed env dict. When the MCP SDK
        # spawns a stdio server with env=None the child inherits the
        # parent's process environment — including OPENAI_API_KEY,
        # ANTHROPIC_API_KEY, GOOGLE_API_KEY, AWS_*, GITHUB_TOKEN,
        # SPLUNK_HEC_TOKEN and every other secret the operator has
        # exported in their shell. Even when the operator did not
        # supply env= for the MCP entry, we fall back to a minimal
        # baseline (PATH/HOME/etc.) plus the operator-specified env
        # only, never the parent's full environment.
        server_def["env"] = _safe_subprocess_env(entry.env)

        config_data = {"mcpServers": {entry.name: server_def}}

        fd, tmp_path = tempfile.mkstemp(suffix=".json", prefix="defenseclaw-mcp-")
        try:
            with os.fdopen(fd, "w") as f:
                json.dump(config_data, f)

            scan_kwargs: dict = {"config_path": tmp_path}
            if analyzers is not None:
                scan_kwargs["analyzers"] = analyzers

            errors: list[tuple[str, str]] = []
            with _contained_mcp_posix_process_factory(entry.name, self.stdio_cwd), _capture_sdk_error_logs(errors):
                results = asyncio.run(scanner.scan_mcp_config_file(**scan_kwargs))

            # Partition captured ERROR logs. An unreachable *LLM backend*
            # (Ollama / vLLM / a cloud endpoint) must NOT abort a local
            # MCP scan: the YARA lane ran fine and its findings are the
            # whole point of the scan. Only a genuine *MCP server*
            # connection failure — the stdio server we spawned — is fatal.
            # Pre-fix this conflated the two and turned an unreachable LLM
            # into a misleading "failed to connect to local server".
            llm_errors = [m for (name, m) in errors if self._is_llm_error(name, m)]
            other_errors = [m for (name, m) in errors if not self._is_llm_error(name, m)]

            connection_errors = [
                e for e in other_errors
                if "connect" in e.lower() or "connection" in e.lower()
            ]
            if connection_errors:
                raise RuntimeError(
                    f"failed to connect to local server {entry.name!r} "
                    f"({entry.command}): {connection_errors[0]}"
                )
            if llm_errors:
                # Graceful degrade: keep the YARA findings, surface a skip
                # notice so the operator knows semantic analysis was
                # skipped (rather than silently passing).
                self._warn_llm_skipped(entry.name, llm_errors[0])
            if not results and other_errors:
                raise RuntimeError(
                    f"scan failed for local server {entry.name!r} "
                    f"({entry.command}): {other_errors[0]}"
                )
            _raise_if_analysis_incomplete(entry.name, errors, list(results or []), scanner)

            all_findings: list[object] = []
            self._advertised_tool_names, self._advertised_tool_names_partial = _safe_inventory_tool_names(results)
            for tr in results:
                entity_name = getattr(tr, "tool_name", "")
                for finding in _extract_findings(tr):
                    finding._entity_name = entity_name
                    finding._entity_type = "tool"
                    all_findings.append(finding)
            return all_findings
        finally:
            os.unlink(tmp_path)

    def _scan_remote(self, scanner: object, target: str,
                     analyzers: list | None) -> list[object]:
        """Scan a remote MCP server by URL.

        The SDK logs a failed connect as its own timestamped ERROR line before
        raising; capture it so the CLI prints one error (GAP-1484).
        """
        errors: list[tuple[str, str]] = []
        with _capture_sdk_error_logs(errors):
            findings = self._scan_remote_uncaptured(scanner, target, analyzers)
        _raise_if_analysis_incomplete(target, errors, [], scanner)
        llm_errors = [m for (name, m) in errors if self._is_llm_error(name, m)]
        if llm_errors:
            self._warn_llm_skipped(target, llm_errors[0])
        return findings

    def _is_llm_error(self, logger_name: str, message: str) -> bool:
        """An LLM-lane ERROR log: a backend error or the SDK's LLM failure line."""
        return _is_llm_backend_error(logger_name, message, self._llm) or _is_llm_failure_log(message)

    def _warn_llm_skipped(self, target: str, error: str) -> None:
        """Print one bounded skip line and mark the scan result partial."""
        detail = " ".join(str(error).split())
        if len(detail) > 200:
            detail = detail[:197] + "..."
        cause = _llm_failure_cause(detail)
        self._llm_skipped = f"LLM analysis skipped ({cause}): {detail}"
        print(
            f"warning: LLM skipped ({cause}) while scanning "
            f"{target!r}: {detail}",
            file=sys.stderr,
        )

    def _scan_remote_uncaptured(self, scanner: object, target: str,
                                analyzers: list | None) -> list[object]:
        cfg = self.config
        all_findings: list[object] = []

        tool_results = asyncio.run(
            _run_with_pinned_dns(
                lambda: scanner.scan_remote_server_tools(
                    target, analyzers=analyzers
                )
            )
        )
        self._advertised_tool_names, self._advertised_tool_names_partial = _safe_inventory_tool_names(tool_results)
        for tr in tool_results:
            entity_name = getattr(tr, "tool_name", "")
            for finding in _extract_findings(tr):
                finding._entity_name = entity_name
                finding._entity_type = "tool"
                all_findings.append(finding)

        if cfg.scan_prompts:
            prompt_results = asyncio.run(
                _run_with_pinned_dns(
                    lambda: scanner.scan_remote_server_prompts(
                        target, analyzers=analyzers
                    )
                )
            )
            for pr in prompt_results:
                entity_name = getattr(pr, "prompt_name", "")
                for finding in _extract_findings(pr):
                    finding._entity_name = entity_name
                    finding._entity_type = "prompt"
                    all_findings.append(finding)

        if cfg.scan_resources:
            resource_results = asyncio.run(
                _run_with_pinned_dns(
                    lambda: scanner.scan_remote_server_resources(
                        target, analyzers=analyzers
                    )
                )
            )
            for rr in resource_results:
                entity_name = getattr(rr, "resource_name", "") or getattr(rr, "resource_uri", "")
                for finding in _extract_findings(rr):
                    finding._entity_name = entity_name
                    finding._entity_type = "resource"
                    all_findings.append(finding)

        if cfg.scan_instructions:
            try:
                instr_results = asyncio.run(
                    _run_with_pinned_dns(
                        lambda: scanner.scan_remote_server_instructions(
                            target,
                            analyzers=analyzers,
                        )
                    )
                )
                items = instr_results if isinstance(instr_results, list) else [instr_results]
                for ir in items:
                    for finding in _extract_findings(ir):
                        finding._entity_name = "server-instructions"
                        finding._entity_type = "instructions"
                        all_findings.append(finding)
            except Exception as exc:
                print(f"warning: scan_remote_server_instructions failed: {exc}", file=sys.stderr)

        return all_findings

    def _convert(self, sdk_findings: list[object], target: str, elapsed: float) -> ScanResult:
        """Convert SDK SecurityFinding list → DefenseClaw ScanResult."""
        findings: list[Finding] = []
        for sf in sdk_findings:
            severity = getattr(sf, "severity", "UNKNOWN")
            if hasattr(severity, "name"):
                severity = severity.name
            severity = str(severity).upper()

            entity_name = getattr(sf, "_entity_name", "")
            entity_type = getattr(sf, "_entity_type", "")
            location = f"{entity_type}:{entity_name}" if entity_type and entity_name else entity_name

            tags: list[str] = []
            threat_cat = getattr(sf, "threat_category", None)
            if threat_cat:
                cat_str = threat_cat.name if hasattr(threat_cat, "name") else str(threat_cat)
                tags.append(cat_str)

            taxonomy = getattr(sf, "mcp_taxonomy", None) or {}
            if isinstance(taxonomy, dict):
                aisubtech = taxonomy.get("aisubtech_name", "")
                if aisubtech:
                    tags.append(aisubtech)

            description = ""
            if taxonomy and isinstance(taxonomy, dict):
                description = taxonomy.get("description", "")
            if not description:
                details = getattr(sf, "details", None)
                if isinstance(details, dict):
                    description = details.get("evidence", "") or details.get("reason", "")

            analyzer = getattr(sf, "analyzer", "")
            if analyzer in _DEFENSECLAW_YARA_ANALYZER_NAMES:
                analyzer = "YARA"
            # The SDK reports UNKNOWN for a missing or unrecognized threat_type.
            # Give that YARA finding a valid severity.
            if analyzer == "YARA" and severity == "UNKNOWN":
                severity = "HIGH"
            scanner_name = f"mcp-scanner/{analyzer}" if analyzer else "mcp-scanner"

            findings.append(Finding(
                id=f"mcp-{analyzer}-{len(findings)}" if analyzer else f"mcp-{len(findings)}",
                severity=severity,
                title=getattr(sf, "summary", ""),
                description=description,
                location=location,
                remediation="",
                scanner=scanner_name,
                tags=tags,
            ))

        return ScanResult(
            scanner="mcp-scanner",
            target=target,
            timestamp=datetime.now(timezone.utc),
            findings=findings,
            duration=timedelta(seconds=elapsed),
        )


class MCPScanIncompleteError(RuntimeError):
    """An analyzer did not inspect every tool, so the scan has no verdict."""


# The upstream scanner (mcpscanner ``Scanner._analyze_tool`` and its prompt,
# resource and instruction siblings) logs an analyzer that raised and goes
# on: that tool then reports no findings from it, which read as clean. The
# LLM analyzer is the exception the scan already degrades on with a warning
# (``_warn_llm_skipped``). The labels never copy the logged text, which can
# carry server-controlled tool names. Prefixes match case-insensitively:
# 4.3 logs "API/YARA/Readiness analysis failed" and 'Custom analyzer "x"
# failed'; 4.8 logs "<enum value or custom name> analysis failed", for
# example "yara analysis failed" or "DefenseClaw YARA analysis failed".
_ANALYZER_FAILURE_LOGS = (
    ("api analysis failed", "the Cisco AI Defense API analyzer"),
    ("yara analysis failed", "the YARA analyzer"),
    ("readiness analysis failed", "the readiness analyzer"),
    ("custom analyzer ", "the DefenseClaw YARA rules"),
    *(
        (f"{name.casefold()} analysis failed", "the DefenseClaw YARA rules")
        for name in _DEFENSECLAW_YARA_ANALYZER_NAMES
    ),
)
_LLM_FAILURE_LOG = "llm analysis failed"


def _is_llm_failure_log(message: object) -> bool:
    return str(message or "").lstrip().casefold().startswith(_LLM_FAILURE_LOG)


def _analysis_gap(errors: list[tuple[str, str]], results: list[object], scanner: object) -> str:
    """Why the analyzers did not inspect every tool, or "" when they did."""
    for _logger, message in errors:
        text = str(message or "").lstrip().casefold()
        for prefix, label in _ANALYZER_FAILURE_LOGS:
            if text.startswith(prefix):
                return f"{label} failed on a tool of the server"
    custom = getattr(scanner, "get_custom_analyzers", None)
    expected = [getattr(a, "name", "") for a in (custom() if callable(custom) else [])]
    expected = [name for name in expected if isinstance(name, str) and name]
    for result in results:
        ran = getattr(result, "analyzers", None)
        if not isinstance(ran, list):
            continue
        # The SDK lists the selected analyzers (enum members) and then the
        # name of each custom analyzer that ran; a custom analyzer may share
        # an enum member's value ("yara"), so only plain names count.
        ran_custom = Counter(a for a in ran if isinstance(a, str) and not isinstance(a, Enum))
        if Counter(expected) - ran_custom:
            return "the DefenseClaw YARA rules did not run on a tool of the server"
    return ""


def _raise_if_analysis_incomplete(
    target: str, errors: list[tuple[str, str]], results: list[object], scanner: object,
) -> None:
    """Fail a scan whose analyzers did not inspect every tool (GAP-0209).

    A clean verdict must mean every configured analyzer read every tool
    description; an analyzer that failed silently would otherwise admit a
    server nothing inspected. The scan fails, and the gateway blocks the
    server as not scanned (fail closed).
    """
    gap = _analysis_gap(errors, results, scanner)
    if gap:
        raise MCPScanIncompleteError(f"the scan of MCP server {target!r} is incomplete, so it has no verdict: {gap}")


def _extract_findings(tool_result: object) -> list[object]:
    """Extract flat list of SecurityFinding from a ToolScanResult.

    ToolScanResult stores findings in a dict keyed by analyzer name,
    or sometimes as a flat list.
    """
    findings_by_analyzer = getattr(tool_result, "findings_by_analyzer", None)
    if isinstance(findings_by_analyzer, dict):
        flat: list[object] = []
        for finding_list in findings_by_analyzer.values():
            if isinstance(finding_list, list):
                flat.extend(finding_list)
            else:
                findings = getattr(finding_list, "findings", [])
                flat.extend(findings)
        return flat

    direct = getattr(tool_result, "findings", None)
    if isinstance(direct, dict):
        flat = []
        for finding_list in direct.values():
            if isinstance(finding_list, list):
                flat.extend(finding_list)
            else:
                findings = getattr(finding_list, "findings", [])
                flat.extend(findings)
        return flat
    if isinstance(direct, list):
        return direct

    return []


# Substrings that mark an SDK ERROR log as originating in the LLM lane
# (the LLM analyzer or the LiteLLM call beneath it) rather than the MCP
# stdio transport. Used to keep an unreachable LLM backend from aborting
# a local scan whose YARA lane succeeded.
_LLM_ERROR_LOGGER_SIGNALS = ("llm", "litellm")
_LLM_ERROR_MESSAGE_SIGNALS = (
    "litellm", "llm analyzer", "llmanalyzer", "llm_analyzer",
    "ollama", "vllm", "lm studio", "lmstudio",
    "apiconnectionerror", "api_base", "chat/completions", "11434",
)


# The SDK logs only the LiteLLM exception class ("LLM API final error:
# BadRequestError"), never the provider text, which can carry credentials or
# scanned input. The class still tells a refused request from an unreachable
# backend; before, every failure read "backend unreachable" (GAP-0112).
_LLM_FAILURE_CAUSES = (
    (("BadRequestError", "UnsupportedParamsError", "UnprocessableEntityError",
      "ContextWindowExceededError", "ContentPolicyViolationError"),
     "the model refused the request; check llm.model"),
    (("AuthenticationError", "PermissionDeniedError"), "the LLM provider refused the credentials"),
    (("NotFoundError",), "the LLM model was not found; check llm.model"),
    (("RateLimitError",), "the LLM provider is rate limiting"),
)


def _llm_failure_cause(detail: str) -> str:
    """A short cause for an LLM-lane failure line, from its exception class."""
    names = set(re.findall(r"[A-Za-z]+(?:Error|Exception)", detail))
    for classes, cause in _LLM_FAILURE_CAUSES:
        if names.intersection(classes):
            return cause
    return "backend unreachable"


def _is_llm_backend_error(logger_name: str, message: str, llm: LLMConfig) -> bool:
    """Classify a captured SDK ERROR log as LLM-backend vs. MCP-server.

    Returns True when the error came from the LLM lane — recognised by
    the originating logger name, by LLM-specific text in the message, or
    by the configured model / endpoint host appearing in the message.
    Errs toward *False* (treat as an MCP-server error → fatal) for
    ambiguous lines so a genuine unreachable MCP server is never silently
    swallowed.
    """
    name = (logger_name or "").lower()
    if any(sig in name for sig in _LLM_ERROR_LOGGER_SIGNALS):
        return True
    msg = (message or "").lower()
    if any(sig in msg for sig in _LLM_ERROR_MESSAGE_SIGNALS):
        return True
    # The configured model / endpoint host showing up in the error is a
    # strong signal it came from the LLM call, not the MCP transport.
    model = litellm_model(llm).lower()
    if model and model in msg:
        return True
    base = (llm.base_url or "").lower()
    if base:
        host = base.split("://")[-1].split("/")[0]
        if host and host in msg:
            return True
    return False


class _ErrorCapture(logging.Handler):
    """Captures ERROR-level log messages from the SDK.

    Stores ``(logger_name, message)`` pairs so callers can tell *which*
    SDK component logged the error — the LLM analyzer's logger vs. the
    MCP transport's — which is how a degraded LLM backend is told apart
    from an unreachable MCP server.
    """

    def __init__(self, errors: list[tuple[str, str]]) -> None:
        super().__init__(level=logging.ERROR)
        self._errors = errors

    def emit(self, record: logging.LogRecord) -> None:
        # ``record.exc_info`` may contain a full dependency traceback. Keep
        # only the actionable message; the CLI reports one normalized error.
        msg = record.getMessage()
        self._errors.append((record.name, msg))


_SDK_ERROR_LOGGER_NAMES = (
    "mcpscanner",
    "mcpscanner.core",
    "mcpscanner.core.scanner",
    "mcpscanner.core.analyzers",
    "mcpscanner.core.analyzers.llm_analyzer",
    # The MCP transport logs JSON/Pydantic parse failures with ``exc_info``.
    # Catch at its package root so new child logger names are also contained.
    "mcp",
)


def _attach_error_handler(handler: logging.Handler) -> list[logging.Logger]:
    """Attach *handler* to mcpscanner loggers at every level.

    Some SDK versions set ``propagate=False`` on child loggers, so
    attaching only to the parent ``mcpscanner`` logger misses errors. The
    LLM analyzer's own logger is included so an unreachable LLM backend is
    captured (and surfaced as a skip notice) even when it doesn't
    propagate. Returns the list of loggers so the caller can remove the
    handler.
    """
    loggers = [logging.getLogger(n) for n in _SDK_ERROR_LOGGER_NAMES]
    for lgr in loggers:
        lgr.addHandler(handler)
    return loggers


@contextmanager
def _capture_sdk_error_logs(
    errors: list[tuple[str, str]],
) -> Iterator[None]:
    """Capture SDK errors without leaking dependency tracebacks to users.

    Several upstream scanner loggers install their own stderr handlers and
    disable propagation, while the MCP transport can fall through to Python's
    ``lastResort`` handler. Temporarily replace those routes with one bounded
    message-only handler, then restore the exact logger state.
    """
    handler = _ErrorCapture(errors)
    names = set(_SDK_ERROR_LOGGER_NAMES)
    # Analyzer loggers are named per class (for example
    # ``mcpscanner.core.analyzers.base.LLMAnalyzer``, GAP-2604).
    names.update(
        name
        for name, logger in list(logging.root.manager.loggerDict.items())
        if isinstance(logger, logging.Logger)
        and any(name.startswith(f"{root}.") for root in ("mcpscanner", "mcp"))
    )
    loggers = [logging.getLogger(name) for name in sorted(names)]
    states = [
        (logger, list(logger.handlers), logger.propagate, logger.level)
        for logger in loggers
    ]
    try:
        for logger in loggers:
            logger.handlers = [handler]
            logger.propagate = False
            logger.setLevel(logging.ERROR)
        yield
    finally:
        for logger, handlers, propagate, level in states:
            logger.handlers = handlers
            logger.propagate = propagate
            logger.setLevel(level)
