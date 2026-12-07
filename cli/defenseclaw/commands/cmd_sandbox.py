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

"""defenseclaw sandbox — run coding agents in NVIDIA OpenShell sandboxes.

The commands are implemented by the Go ``defenseclaw-gateway sandbox`` tree
(internal/cli/sandbox.go). This module declares the same commands and flags as
Click stubs, so ``--help`` and the documentation check see the real grammar,
and each stub replaces this process with the gateway binary, forwarding the
arguments exactly as typed. The command tree is pinned in
internal/cli/testdata/sandbox_commands.json; cli/tests/test_cmd_sandbox.py
checks the stubs against it both ways.
"""

from __future__ import annotations

import os
import sys
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any, NoReturn

import click

from defenseclaw import ux

# The gateway refuses these platforms with exit status 3; the stub does the
# same without starting it.
UNSUPPORTED_PLATFORM_MESSAGE = "OpenShell sandboxes run on Linux and macOS only; Windows and WSL2 are not supported"
UNSUPPORTED_EXIT_CODE = 3

# Tests replace this to capture the argv instead of replacing the process.
_execv = os.execv


# --- Command declarations ----------------------------------------------------
#
# Each entry mirrors one cobra command. ``go_type`` is the pflag value type the
# manifest records; the Click option is shaped from it (bool flags, repeatable
# array/slice flags, integers). Help strings are the Go ones.


@dataclass(frozen=True)
class _Flag:
    name: str
    go_type: str
    help: str
    short: str = ""
    default: str = ""
    metavar: str = ""
    hidden: bool = False


@dataclass(frozen=True)
class _Arg:
    name: str
    required: bool = True
    many: bool = False


@dataclass(frozen=True)
class _Cmd:
    path: tuple[str, ...]
    short: str
    long: str = ""
    args: tuple[_Arg, ...] = ()
    flags: tuple[_Flag, ...] = ()
    example: str = ""


_OUTPUT = _Flag("output", "string", "output format: text or json", short="o", default="text", metavar="FORMAT")
# --json is the same as --output json (GAP-1247).
_JSON = _Flag("json", "bool", "same as --output json")
_YES = _Flag("yes", "bool", "answer every question with its default", short="y")
# run and connect: a mount's changes are kept, a copy's stay in the sandbox.
_SESSION_YES = _Flag(
    "yes",
    "bool",
    "take the defaults at the end of the session (mount: keep the changes; copy: leave them in the sandbox for later "
    "pull --apply, --branch or --patch-out FILE)",
    short="y",
)


# --backend on the commands that choose a backend (sandboxcli.App.UseBackend).
_BACKEND = _Flag(
    "backend",
    "string",
    "sandbox backend: openshell or box (default: sandbox.backend, else openshell)",
    metavar="BACKEND",
)
# --all on doctor and teardown: every backend set up on this computer.
_ALL_BACKENDS = _Flag("all", "bool", "every backend set up on this computer")


def _policy_flags() -> tuple[_Flag, ...]:
    return (
        _OUTPUT,
        _JSON,
        _Flag("sandbox", "string", "the policy of this sandbox", metavar="NAME"),
        _Flag("harness", "string", "resolve for this harness", metavar="HARNESS"),
        _Flag("pack", "string", "resolve with this pack", metavar="PACK"),
        _Flag("profile", "string", "resolve with this profile", metavar="PROFILE"),
        _Flag("copy", "bool", "resolve for a copy-mode run"),
        _Flag("safe", "bool", "resolve for a --safe run"),
        _Flag("unmask", "stringArray", "resolve with these --unmask globs", metavar="GLOB"),
    )


def _wrapper_flags() -> tuple[_Flag, ...]:
    return (
        _Flag("shell", "string", "bash, zsh or fish (default: $SHELL)", metavar="SHELL"),
        _Flag("rc", "string", "rc file to edit (default: the shell's)", metavar="PATH"),
    )


def _decide_flags() -> tuple[_Flag, ...]:
    return (
        _Flag("always", "bool", "keep the decision for future sandboxes"),
        _Flag("reason", "string", "note recorded with the decision", metavar="TEXT"),
    )


SANDBOX_COMMANDS: tuple[_Cmd, ...] = (
    _Cmd(
        ("setup",),
        "One-time setup: OpenShell, bind mounts, telemetry, harnesses, wrappers, images",
        long=(
            "Checks this machine, installs OpenShell with NVIDIA's installer when you agree and "
            'configures your local OpenShell gateway (backed up and restored by "sandbox teardown"): '
            "on Linux it enables project-folder bind mounts and turns OpenShell's upstream telemetry "
            "off unless you keep it; on a Mac it switches the gateway to OpenShell's MicroVM driver. "
            "Then it records the harnesses, offers shell wrappers and builds the harness images."
        ),
        flags=(
            _Flag(
                "install",
                "bool",
                "install the backend, or upgrade an older supported release in place (OpenShell: "
                "NVIDIA's pinned, sha256-verified installer, which uses sudo on Linux)",
            ),
            _Flag("install-openshell", "bool", "same as --install with the OpenShell backend"),
            _Flag(
                "discard-recovery",
                "bool",
                "Box only: privately archive a stuck setup journal and print its path; "
                "review the current config, then run setup --install. The archive may "
                "hold the only earlier version 9 config; the config.yaml.v9.bak backup may be older.",
            ),
            _BACKEND,
            _Flag(
                "no-mounts",
                "bool",
                "leave bind mounts off (Linux); no Claude Code or Codex sandbox can then start, "
                "a --copy run included, and other harnesses run on a copy",
            ),
            _Flag("wrappers", "bool", "make the harness commands run sandboxed without asking"),
            _Flag("no-wrappers", "bool", "do not offer the shell wrappers"),
            _Flag(
                "non-interactive",
                "bool",
                "never prompt: take the defaults and skip steps that need consent",
            ),
            _YES,
            _Flag(
                "harness",
                "stringSlice",
                "harness to set up, added to sandbox.harnesses "
                "(repeatable; default: sandbox.harnesses, else claude and codex)",
                metavar="HARNESS",
            ),
            _Flag("upstream-telemetry", "bool", "keep OpenShell's anonymous usage telemetry on"),
            _Flag("skip-images", "bool", "do not build the harness images now (the first run builds them)"),
            _Flag(
                "restart-gateway",
                "bool",
                "restart the OpenShell gateway to apply its configuration even while sandboxes run on it",
            ),
        ),
        example="defenseclaw sandbox setup\ndefenseclaw sandbox setup --non-interactive --harness claudecode",
    ),
    _Cmd(
        ("doctor",),
        "Check that this machine can run sandboxes",
        long=(
            "Checks the platform, Landlock, Docker, the OpenShell service, CLI, registration, "
            "version and compute driver (on a Mac, the MicroVM driver: e2fsprogs, its signature, "
            "the sandbox identity and resources), bind mounts, telemetry, ports, the DefenseClaw "
            "daemon, harness images, shell wrappers and the organization policy. Exits 1 when a "
            "check fails, with --output json too and with --json (both print ok=false)."
        ),
        flags=(
            _OUTPUT,
            _JSON,
            _BACKEND,
            _ALL_BACKENDS,
            _Flag("fix", "bool", "apply the fixes doctor can make as your user (asks first)"),
            _Flag("yes", "bool", "apply fixes without asking", short="y"),
        ),
    ),
    _Cmd(
        ("backends",),
        "List the sandbox backends: installed, supported here, enabled",
        long=(
            "Lists the sandbox backends this DefenseClaw has: whether each is installed, its "
            "version and the releases DefenseClaw supports, whether this platform runs it (and "
            "why not), whether sandboxes are on with it, and what it can do. It runs only the "
            "backend's own version command: no daemon, network or container."
        ),
        flags=(_OUTPUT, _JSON),
    ),
    _Cmd(
        ("run",),
        "Run a harness in a sandbox on this folder",
        long=(
            "Runs the harness in a new sandbox on the current folder: on Linux (the Docker driver) "
            "live-mounted by default with a pre-session snapshot, or a copy with --copy; on macOS "
            "(the MicroVM driver) every run works on a copy. The harness is claude, codex, "
            "copilot, opencode, kiro, hermes or antigravity (its command, agy, "
            "works too; amp, cursor-agent and devin are not verified yet, so they do not run). "
            "Skip-permissions mode is on by default; "
            "--safe keeps the harness's own prompts. The harness gets your terminal; when it exits "
            "you get a summary, a review of changed files that can run code on your machine, and "
            "the choice to keep or undo the changes (from a copy: to bring them back, or leave them "
            "in the sandbox for later pull --apply, --branch or --patch-out FILE). Arguments after -- go to the "
            "harness. A headless run in the "
            "foreground (--prompt, or the harness's own print flag after --) deletes its sandbox when "
            "it ends and nothing is left in it to bring back or undo, as --rm does; --keep (or "
            "sandbox.openshell.keep_headless) keeps it. Interactive sessions and --detach runs keep their sandbox."
        ),
        args=(_Arg("harness"), _Arg("harness_args", required=False, many=True)),
        flags=(
            _Flag(
                "name",
                "string",
                "sandbox name, at most 19 lowercase letters, digits and '-' (default <folder>-<random>)",
                metavar="NAME",
            ),
            _Flag(
                "copy",
                "bool",
                "work on a copy of the folder with secrets held back; bring changes back with pull --apply (or "
                "--branch or --patch-out FILE)",
            ),
            _Flag("safe", "bool", "keep the harness's own permission prompts (skip-permissions off)"),
            _Flag(
                "pack",
                "string",
                "sandbox policy pack (open, balanced, strict, or a custom pack)",
                metavar="PACK",
            ),
            _Flag("profile", "string", "network profile: open, balanced or strict", metavar="PROFILE"),
            _Flag(
                "context",
                "stringArray",
                "extra folder mounted read-only (repeatable; mount mode only)",
                metavar="PATH",
            ),
            _Flag(
                "unmask",
                "stringArray",
                "share a masked secret file or glob with the sandbox (repeatable)",
                metavar="GLOB",
            ),
            _Flag(
                "host-port",
                "intSlice",
                "open this localhost port on your machine to the sandbox (repeatable)",
                metavar="PORT",
            ),
            _Flag(
                "credential",
                "stringArray",
                "NAME=host[:port]: give the sandbox a placeholder for $NAME that works only against "
                "that host (repeatable)",
                metavar="NAME=HOST",
            ),
            _Flag(
                "vault",
                "stringArray",
                "NAME: give the sandbox a placeholder for $NAME from your vault; it works only against the host the "
                "vault binds it to (repeatable; see sandbox vault)",
                metavar="NAME",
            ),
            _Flag(
                "github-write",
                "bool",
                "bind your GitHub token (GH_TOKEN or GITHUB_TOKEN) to api.github.com so gh can call the "
                "GitHub API (for example to open pull requests) with everything the token may do; git push "
                "over HTTPS is not covered",
            ),
            _Flag("no-mcp", "bool", "leave the harness's MCP servers behind"),
            _Flag(
                "process-tree",
                "bool",
                "sample the sandbox's processes every 5 seconds (sandbox ps), even where the pack leaves it off",
            ),
            _Flag(
                "detach",
                "bool",
                "run in the background (needs --prompt); follow with sandbox logs -f",
                short="d",
            ),
            _Flag("rm", "bool", "delete the sandbox when the session ends"),
            _Flag(
                "keep",
                "bool",
                "keep the sandbox of a headless run (--prompt), which is otherwise deleted at its end when "
                "nothing is left in it to bring back or undo",
            ),
            _Flag("prompt", "string", "run the harness headless with this prompt", short="p", metavar="TEXT"),
            _Flag(
                "env",
                "stringArray",
                "KEY=VALUE non-secret variable for the sandbox (repeatable)",
                metavar="KEY=VALUE",
            ),
            _Flag(
                "llm",
                "string",
                "model credential to share: auto, none, anthropic, claude-oauth, openai, bedrock or gemini "
                "(default: sandbox.llm, which is auto unless set)",
                metavar="SOURCE",
            ),
            _Flag(
                "bedrock-region",
                "string",
                "Amazon Bedrock region for --llm bedrock "
                "(default $AWS_REGION, then $AWS_DEFAULT_REGION, then us-east-1)",
                metavar="REGION",
            ),
            _Flag("no-snapshot", "bool", "skip the pre-session snapshot (and so undo)"),
            _Flag("no-build", "bool", "fail instead of building a missing harness image"),
            _Flag("new", "bool", "start a new sandbox even when one already holds this folder"),
            _Flag("refresh", "bool", "when resuming a copy-mode sandbox, copy the folder again"),
            _Flag("cpu", "string", "CPU limit, for example 2 or 500m", metavar="CPU"),
            _Flag("memory", "string", "memory limit, for example 4Gi", metavar="MEMORY"),
            _SESSION_YES,
            _BACKEND,
        ),
        example=(
            "defenseclaw sandbox run claude\n"
            "defenseclaw sandbox run codex --copy --name fix-tests\n"
            'defenseclaw sandbox run claude --detach --prompt "fix the failing tests"\n'
            "defenseclaw sandbox run claude --credential STRIPE_API_KEY=api.stripe.com -- --model sonnet"
        ),
    ),
    _Cmd(("list",), "List sandboxes", flags=(_OUTPUT, _JSON)),
    _Cmd(
        ("status",),
        "Show the sandbox subsystem, or one sandbox in detail",
        args=(_Arg("name", required=False),),
        flags=(_OUTPUT, _JSON),
    ),
    _Cmd(
        ("connect",),
        "Resume a sandbox: start it if stopped and attach the harness",
        long=(
            "Resumes a sandbox: starts it when it is stopped and attaches the harness to your terminal, "
            "or with --prompt (or the harness's own print flag after --) runs one prompt headless, which "
            "needs no terminal. A sandbox this command started is stopped again when the session ends; "
            "one that was already running, whose detached run is still going, or that another session is "
            "attached to keeps running. --shell opens a login shell instead, reviewed at its end like a "
            "harness session."
        ),
        args=(_Arg("name"), _Arg("harness_args", required=False, many=True)),
        flags=(
            _Flag("shell", "bool", "open a shell in the sandbox instead of the harness"),
            _Flag("refresh", "bool", "copy-mode: copy the folder into the sandbox again first"),
            _Flag("rm", "bool", "delete the sandbox when the session ends"),
            _SESSION_YES,
            _Flag("prompt", "string", "run the harness headless with this prompt", short="p", metavar="TEXT"),
        ),
        example=(
            "defenseclaw sandbox connect myapp-7f3a\n"
            'defenseclaw sandbox connect myapp-7f3a --prompt "now add the tests"\n'
            "defenseclaw sandbox connect myapp-7f3a --shell"
        ),
    ),
    _Cmd(
        ("exec",),
        "Run a command in a sandbox",
        long="Usage: defenseclaw sandbox exec <name> -- <command> [args...]",
        args=(_Arg("name"), _Arg("command", required=False, many=True)),
        flags=(
            _Flag("workdir", "string", "working directory in the sandbox (default: the project)", metavar="DIR"),
            _Flag("tty", "bool", "allocate a terminal even when this one is not"),
            _Flag("no-tty", "bool", "never allocate a terminal"),
        ),
    ),
    _Cmd(
        ("stop",),
        "Stop a sandbox (it is kept for start or connect)",
        long=(
            "Stops a sandbox and keeps it for start or connect. When its detached run is still going, "
            "the stop ends it: stop asks first on a terminal (--yes does not). Every stop, this one or "
            "one from the TUI, the macOS app or undo, marks the run interrupted and keeps its log, so "
            '"sandbox logs" still shows it. A MicroVM\'s disk is synced before its stop; when that sync '
            "fails the MicroVM keeps running, and stop says what a stop would lose and asks on a terminal "
            "(--yes does not answer that): --discard-unsynced stops it anyway."
        ),
        args=(_Arg("name"),),
        flags=(
            _Flag(
                "yes",
                "bool",
                "stop without asking when a detached run or a session in another terminal is still going",
                short="y",
            ),
            _Flag(
                "discard-unsynced",
                "bool",
                "stop a MicroVM whose disk could not be synced first, losing what it wrote since its last sync",
            ),
        ),
    ),
    _Cmd(
        ("start",),
        "Start a stopped sandbox for a new session",
        long=(
            "Starts a stopped sandbox for a new session. A mounted project gets a fresh undo snapshot, "
            "unless the folder still holds changes an earlier session made that were neither undone nor "
            "kept at its end (a detached run, or one without a terminal to ask on): then the earlier undo "
            'point stays, so "sandbox undo" still reverts them. --new-snapshot accepts those changes and '
            "takes a fresh snapshot. For a stopped Box whose repository policy changed since creation, "
            "--accept-policy-change DIGEST validates and uses exactly the reviewed policy."
        ),
        args=(_Arg("name"),),
        flags=(
            _Flag(
                "accept-policy-change",
                "string",
                "for a stopped Box, use this reviewed repository policy digest (or none if removed)",
            ),
            _Flag("no-snapshot", "bool", "keep the previous session's snapshot instead of taking a new one"),
            _Flag(
                "new-snapshot",
                "bool",
                "take a new snapshot even if the folder still has an earlier session's changes "
                "(undo no longer reverts them)",
            ),
            _Flag(
                "end-vm",
                "bool",
                "start a MicroVM whose workload completed or failed though its VM still runs: OpenShell ends "
                "that VM with no flush first, so what it has not written to its disk is lost",
            ),
        ),
    ),
    _Cmd(
        ("delete",),
        "Delete sandboxes with their providers, credentials and snapshots",
        args=(_Arg("names", many=True),),
        flags=(
            _Flag("yes", "bool", "do not ask", short="y"),
            _Flag("keep-snapshot", "bool", "keep the pre-session snapshot"),
        ),
    ),
    _Cmd(
        ("logs",),
        "Show the output of a sandbox's detached run",
        args=(_Arg("name"),),
        flags=(
            _Flag("follow", "bool", "keep following the output", short="f"),
            _Flag("lines", "int", "lines to show", short="n", default="200", metavar="N"),
        ),
    ),
    _Cmd(
        ("activity",),
        "Show the live activity feed: destinations, blocks, asks, tool blocks, findings",
        flags=(
            _OUTPUT,
            _JSON,
            _Flag("sandbox", "string", "only this sandbox", metavar="NAME"),
            _Flag("follow", "bool", "keep following the feed", short="f"),
            _Flag("since", "uint64", "start after this event sequence number", default="0", metavar="SEQ"),
        ),
    ),
    _Cmd(
        ("destinations",),
        "List the hosts a sandbox reached or tried to reach, its model APIs and any shadow AI",
        args=(_Arg("name"),),
        flags=(_OUTPUT, _JSON),
    ),
    _Cmd(
        ("undo",),
        "Restore the project folder to its pre-session snapshot",
        long=(
            "Restore a mounted project folder to its pre-session snapshot, after a preview. Files git "
            "ignores (dependency directories, build output) have no copy in the snapshot: undo deletes "
            "what the session wrote to Python bytecode caches and names the rest, with what to do about "
            "them, unless sandbox.workdir.undo_ignored has the snapshot keep a copy of node_modules, "
            ".venv and the like, which undo then restores.\n\n"
            "For a copy-mode sandbox (every sandbox on macOS), undo reverts its last `pull --apply` "
            "instead; edits you made since stay."
        ),
        args=(_Arg("name"),),
        flags=(
            _OUTPUT,
            _JSON,
            _Flag("yes", "bool", "do not ask after the preview", short="y"),
            _Flag("preview", "bool", "only show what undo would change"),
            _Flag("restart", "bool", "start the sandbox again afterwards"),
            _Flag("keep-refs", "bool", "leave branches and tags as the session left them"),
        ),
    ),
    _Cmd(
        ("review",),
        "Review the session's changes, flagging files that can run code on this machine",
        long=(
            "Reviews what changed in a mounted project since its pre-session snapshot, flagging "
            "files that can run code on this machine. For a copy-mode sandbox (every sandbox on "
            'macOS) it previews what "sandbox pull" would bring back and applies nothing; with '
            "--output json it prints the pull's result."
        ),
        args=(_Arg("name"),),
        flags=(_OUTPUT, _JSON, _Flag("diff", "bool", "print the unified diff too")),
    ),
    _Cmd(
        ("approvals",),
        "List the asks waiting for you (doors into your machine or network)",
        flags=(
            _OUTPUT,
            _JSON,
            _Flag("sandbox", "string", "only this sandbox", metavar="NAME"),
            _Flag("watch", "bool", "keep watching for new asks"),
        ),
    ),
    _Cmd(("approve",), "Approve an ask", args=(_Arg("name"), _Arg("id")), flags=_decide_flags()),
    _Cmd(("reject",), "Reject an ask", args=(_Arg("name"), _Arg("id")), flags=_decide_flags()),
    _Cmd(
        ("unblock",),
        "Lift an egress block for one sandbox or for every sandbox",
        long=(
            "Lifts a block of the blocklist feed or of the profile's default (IP addresses under open, "
            "hosts off the allowlist under balanced) for one sandbox (--sandbox NAME) or for every "
            "sandbox (--always). With --always, --sandbox NAME names the sandbox whose policy checks the "
            "unblock; on a managed computer, which keeps it for you through one of your sandboxes, your only "
            "sandbox is used without it. It cannot lift a block-list entry: remove your own with "
            "`defenseclaw sandbox policy block --remove HOST`; a pack's, the repository policy's "
            "(.defenseclaw/sandbox.yaml) and your organization's stay. Nor does it open a private network "
            "(add the exact host to sandbox.egress.allow), this machine (run the sandbox with --host-port "
            "PORT) or a cloud metadata or link-local address."
        ),
        args=(_Arg("host"),),
        flags=(
            _Flag(
                "sandbox",
                "string",
                "unblock for this sandbox only (with --always: the sandbox whose policy checks it)",
                metavar="NAME",
            ),
            _Flag("always", "bool", "unblock for every sandbox from now on"),
        ),
    ),
    _Cmd(
        ("pull",),
        "Bring a copy-mode sandbox's work back (3-way apply, a branch, or a patch)",
        long=(
            "Brings a copy-mode sandbox's work back after a review: --apply merges it into your working "
            "tree (3-way), --branch puts it on branch dc/<name>, --patch-out writes a patch. When --apply "
            "cannot merge (a conflict, or git older than 2.38), your working tree is left as it was, the "
            "changes go to branch dc/<name> and a patch instead, and pull exits with status 4."
        ),
        args=(_Arg("name"),),
        flags=(
            _OUTPUT,
            _JSON,
            _Flag("apply", "bool", "merge the changes into your working tree (3-way)"),
            _Flag("branch", "bool", "put the changes on branch dc/<name>"),
            _Flag("branch-name", "string", "put the changes on this branch", metavar="BRANCH"),
            _Flag("patch-out", "string", "write the changes to this patch file", metavar="FILE"),
            _Flag("force", "bool", "override blocking review gates, an existing branch or patch file"),
            _Flag("accept-sensitive", "bool", "bring back changes that can run code on this machine"),
        ),
    ),
    _Cmd(
        ("discover",),
        "Find the AI components inside a running sandbox now (MCP servers, skills, CLIs, agents)",
        long=(
            "Reads what the agent installed and configured inside a running sandbox (MCP servers, skills, "
            "rules, plugins, AI CLIs and agents, environment variable names, shell history mentions and, "
            "for a copy, package manifests) and lists the AI components found. The daemon does this on "
            "its own once the sandbox is ready and every ai_discovery.scan_interval_min while it runs; "
            'the AI inventory ("defenseclaw agent usage --sandbox NAME") shows the result after its next '
            "scan."
        ),
        args=(_Arg("name"),),
        flags=(_OUTPUT, _JSON),
    ),
    _Cmd(
        ("ps",),
        "List the processes of a sandbox whose process tree is on",
        long=(
            "Lists the processes running in a sandbox whose process tree is on (a pack's "
            'observe.process_tree: true, or "sandbox run --process-tree"): pid, parent, uptime and '
            "command line, the values of arguments that name secrets replaced. --tree shows each process "
            "under its parent. The daemon samples the sandbox every 5 seconds while it runs (every 15 "
            "seconds on a Mac when sampling its MicroVM is slow) and adds what OpenShell reports of "
            "processes starting and exiting, so a process that starts and ends between two samples, "
            "unreported, is not seen. The agent chooses its processes' names and arguments."
        ),
        args=(_Arg("name"),),
        flags=(_OUTPUT, _JSON, _Flag("tree", "bool", "show each process under its parent")),
    ),
    _Cmd(("policy",), "Show, explain and adjust the sandbox policy"),
    _Cmd(
        ("policy", "show"),
        "Show the effective sandbox policy",
        flags=(
            *_policy_flags(),
            _BACKEND,
            _Flag(
                "rendered",
                "bool",
                "print the backend-native policy the sandbox runs with now, as the backend holds it (needs --sandbox)",
            ),
        ),
    ),
    _Cmd(
        ("policy", "explain"),
        "Show every resolved setting and where it comes from (pack, config, flag, organization)",
        flags=(
            *_policy_flags(),
            _BACKEND,
            _Flag("sources", "bool", "on a managed computer, say where each value of your policy comes from"),
        ),
    ),
    _Cmd(
        ("policy", "test"),
        "Show what the egress policy decides for a destination, the rule and where it comes from",
        long=(
            "Show what the egress policy decides for a destination: allowed or blocked, the rule of the "
            "egress proxy's order that decides, and the setting that holds it. It asks the same decider "
            "the egress proxy uses. --sandbox tests that sandbox's policy (its unblocks included); "
            "otherwise --pack, --profile and --harness resolve the policy a run in this folder would get, "
            "without the daemon. --fixture checks a YAML or JSON list of {host, port, binary, expect: "
            "allow|block, rule} and exits 1 on any mismatch."
        ),
        flags=(
            _OUTPUT,
            _JSON,
            _Flag("sandbox", "string", "test this sandbox's policy (its unblocks included)", metavar="NAME"),
            _Flag("pack", "string", "resolve with this pack", metavar="PACK"),
            _Flag("profile", "string", "resolve with this profile", metavar="PROFILE"),
            _Flag("harness", "string", "resolve for this harness", metavar="HARNESS"),
            _Flag(
                "host",
                "string",
                "the destination host (or host:port), given once (list several with --fixture)",
                metavar="HOST",
            ),
            _Flag("port", "int", "the destination port (0: any port the policy carries)", default="0", metavar="PORT"),
            _Flag("binary", "string", "the program that connects (shown in the report)", metavar="PATH"),
            _Flag(
                "fixture",
                "string",
                "check every destination of this YAML or JSON list; exit 1 on a mismatch",
                metavar="FILE",
            ),
            _BACKEND,
        ),
    ),
    _Cmd(
        ("policy", "suggest"),
        "Suggest a pack (balanced plus what sandboxes reached) from their recorded destinations",
        long=(
            "Record, then lock: read the destinations your sandboxes reached (kept across daemon restarts "
            "and stops) and suggest a pack that extends balanced with every host they reached that "
            "balanced's curated allowlist does not cover. Hosts only ever refused, shadow AI, hosts on the "
            "blocklist feed and the sandbox's own model provider and --credential endpoints are listed "
            "apart, not suggested. --pack-out writes the pack to a new file, --diff shows what it changes "
            "against the effective policy. Nothing is applied."
        ),
        flags=(
            _OUTPUT,
            _JSON,
            _Flag("sandbox", "string", "only this sandbox's destinations", metavar="NAME"),
            _Flag("pack-out", "string", "write the suggested pack (extends balanced) to this new file", metavar="FILE"),
            _Flag("diff", "bool", "show what the suggested pack changes against the effective policy"),
        ),
    ),
    _Cmd(
        ("policy", "allow"),
        "Allow a destination under your sandbox policy",
        args=(_Arg("hosts", many=True),),
        flags=(
            _Flag("remove", "bool", "remove the hosts from sandbox.egress.allow instead"),
            _Flag(
                "sandbox", "string", "on a managed computer, use this sandbox's policy to check the decision",
                metavar="NAME",
            ),
        ),
    ),
    _Cmd(
        ("policy", "block"),
        "Block a destination under your sandbox policy",
        args=(_Arg("hosts", many=True),),
        flags=(
            _Flag("remove", "bool", "remove the hosts from sandbox.egress.block instead"),
            _Flag(
                "sandbox", "string", "on a managed computer, use this sandbox's policy to check the decision",
                metavar="NAME",
            ),
        ),
    ),
    _Cmd(("pack",), "Inspect sandbox policy packs"),
    _Cmd(("pack", "list"), "List the built-in and custom packs with their sha256 digests", flags=(_OUTPUT, _JSON)),
    _Cmd(
        ("pack", "show"),
        "Print a pack and its sha256 digest (for openshell.admin.required_pack_digest)",
        args=(_Arg("pack"),),
        flags=(_OUTPUT, _JSON),
    ),
    _Cmd(("pack", "validate"), "Validate a pack file strictly", args=(_Arg("path"),), flags=(_BACKEND,)),
    _Cmd(
        ("vault",),
        "Keep your secrets for your sandboxes: list, add, replace, bind and remove",
        long=(
            "The vault keeps your secrets for your sandboxes. Each secret is bound to the one host it may be sent "
            'to. Start a sandbox with "--vault NAME" and the agent inside sees only a placeholder in $NAME; '
            "OpenShell puts the real value in on the way out, to that host only. DefenseClaw also captures secrets "
            "for you: when an agent in a sandbox is given a secret with a well-known shape (an Anthropic, OpenAI, "
            "GitHub, Slack, Stripe or Google API key), in a prompt or a tool call, the secret goes into your vault and "
            "the call is stopped before the value reaches the model. The vault is a file only your account can read, "
            "in your DefenseClaw state directory. Values are never printed: list and show give names, hosts and "
            "status only."
        ),
    ),
    _Cmd(("vault", "list"), "List your secrets (names, hosts and status; never values)", flags=(_OUTPUT, _JSON)),
    _Cmd(
        ("vault", "show"),
        "Show one secret's host, status, source and use (never its value)",
        args=(_Arg("name"),),
        flags=(_OUTPUT, _JSON),
    ),
    _Cmd(
        ("vault", "add"),
        "Add a secret bound to one host (asks for the value with echo off)",
        long=(
            "Adds a secret. NAME is the environment variable the sandbox sees (for example STRIPE_API_KEY); --host "
            "is the only host the value is ever sent to (api.stripe.com, or host:port). The value is typed with echo "
            "off, or piped with --value-stdin; it never goes on the command line."
        ),
        args=(_Arg("name"),),
        flags=(
            _Flag("host", "string", "the only host the secret may be sent to (host or host:port)", metavar="HOST"),
            _Flag("value-stdin", "bool", "read the value from standard input (one line)"),
        ),
    ),
    _Cmd(
        ("vault", "replace"),
        "Replace a secret's value (after you rotate it)",
        args=(_Arg("name"),),
        flags=(_Flag("value-stdin", "bool", "read the value from standard input (one line)"),),
    ),
    _Cmd(
        ("vault", "confirm"),
        "Confirm a captured secret is yours, so sandboxes can use it",
        long=(
            "A secret DefenseClaw captured from a sandbox is unconfirmed until you confirm it: an agent in a "
            "sandbox can make a call that looks like your prompt, so a captured value may be one it planted. "
            "confirm shows where the secret came from and the last 4 characters of its value, then asks."
        ),
        args=(_Arg("name"),),
        flags=(_Flag("yes", "bool", "do not ask", short="y"),),
    ),
    _Cmd(
        ("vault", "bind"),
        "Set the one host a secret may be sent to",
        args=(_Arg("name"),),
        flags=(_Flag("host", "string", "the only host the secret may be sent to (host or host:port)", metavar="HOST"),),
    ),
    _Cmd(
        ("vault", "rename"),
        "Rename a secret (the variable the sandbox sees)",
        args=(_Arg("name"), _Arg("new_name")),
    ),
    _Cmd(
        ("vault", "remove"),
        "Remove a secret from the vault",
        args=(_Arg("name"),),
        flags=(_Flag("yes", "bool", "do not ask", short="y"),),
    ),
    _Cmd(("image",), "Build, list, prune and remove the harness images"),
    _Cmd(
        ("stage-images",),
        "Import offline sandbox images and a pinned harness binary",
        flags=(
            _Flag(
                "from",
                "string",
                "absolute directory with base.tar, supervisor.tar, sandbox.tar and optional claude-ARCH",
                metavar="DIR",
            ),
        ),
    ),
    _Cmd(
        ("image", "build"),
        "Build and hook-verify harness images (default: the configured harnesses)",
        args=(_Arg("harnesses", required=False, many=True),),
        flags=(
            _Flag("force", "bool", "rebuild even when a verified image is current"),
            _Flag("verbose", "bool", "stream the docker build output"),
        ),
    ),
    _Cmd(("image", "list"), "List the harness images", flags=(_OUTPUT, _JSON)),
    _Cmd(
        ("image", "prune"),
        "Remove superseded harness images",
        flags=(_Flag("dry-run", "bool", "only show what would be removed"),),
    ),
    _Cmd(
        ("image", "rm"),
        "Remove the harnesses' images (on a MicroVM gateway also their disks)",
        long=(
            "Removes the images DefenseClaw built for the named harnesses under this data directory: the "
            "harness images and, on the MicroVM driver, the run images and aliases made from them, and "
            "forgets their records. On a MicroVM gateway (a Mac, or Linux on the vm driver) it also removes the "
            "MicroVM disks OpenShell prepared from them (about 5 GB each), once Docker no longer has their "
            "images; that needs the DefenseClaw daemon's list of sandboxes. It refuses, removing nothing, "
            "while a sandbox is recorded with one of the "
            "images: delete that sandbox first. The next run of the harness builds its image again."
        ),
        args=(_Arg("harnesses", many=True),),
        flags=(
            _Flag("yes", "bool", "do not ask", short="y"),
            _Flag("dry-run", "bool", "only show what would be removed"),
        ),
    ),
    _Cmd(
        ("kernel-feed",),
        "Feed Tetragon's exec records into your docker sandboxes' process trees (Linux, a root service)",
        long=(
            "The sandbox kernel feed is a small root service for a Linux host whose administrator runs "
            "Tetragon: it reads Tetragon's exec and exit records of the processes in OpenShell docker sandboxes "
            "and streams each sandbox's to its owner's DefenseClaw gateway, which adds them to the sandbox's "
            "process tree (sandbox run --process-tree): processes that live for milliseconds are recorded too. "
            "It only reads Tetragon (never a policy call), serves members of the docker group, and gives each "
            "of them only their own sandboxes' records; docker-group members can already see every container, "
            "so that filter is a courtesy, not a boundary: one of them can also add process records, real or made "
            "up, to another account's sandbox tree. Without it the tree is the 5 s sample, as before."
        ),
    ),
    _Cmd(
        ("kernel-feed", "install"),
        "Install or update the sandbox kernel feed service (as root; needs a unix-socket Tetragon)",
        long=(
            "Copies the defenseclaw-sensor-helper of this install to "
            "/usr/local/libexec/defenseclaw/defenseclaw-sensor-helper, checks that this host's Tetragon serves "
            "a root-owned unix socket (never a TCP address) and that Docker answers, then writes and starts "
            "defenseclaw-sandbox-feed.service. Run it again after an upgrade to update the feed. Refused on a "
            "managed host: its sandboxes are the managed deployment's, and this per-user feed installer is not "
            "part of it."
        ),
    ),
    _Cmd(("kernel-feed", "uninstall"), "Stop and remove the sandbox kernel feed service (as root)"),
    _Cmd(
        ("kernel-feed", "status"),
        "Show whether the sandbox kernel feed is installed, running and matches this gateway",
        flags=(_OUTPUT, _JSON),
    ),
    _Cmd(
        ("enable",),
        "Make the harness command run sandboxed (a marked block in your shell rc)",
        args=(_Arg("harness"),),
        flags=_wrapper_flags(),
    ),
    _Cmd(
        ("disable",),
        "Stop the harness command from running sandboxed (removes the shell wrapper)",
        args=(_Arg("harness"),),
        flags=_wrapper_flags(),
    ),
    _Cmd(
        ("teardown",),
        "Remove every DefenseClaw sandbox, provider, profile, image, gateway change and wrapper",
        long=(
            "Deletes DefenseClaw's sandboxes, OpenShell providers and provider profiles and its harness "
            "images, restores the OpenShell gateway configuration that setup changed (when nobody changed "
            "it since), removes the shell wrappers and turns sandbox.enabled off. OpenShell itself stays "
            'installed. "defenseclaw uninstall" runs it.'
        ),
        flags=(
            _Flag("yes", "bool", "do not ask", short="y"),
            _Flag("dry-run", "bool", "only show what would be removed"),
            _Flag("keep-images", "bool", "keep the harness images"),
            _BACKEND,
            _ALL_BACKENDS,
        ),
    ),
)


# --- Click shaping -----------------------------------------------------------


class _PortList(click.ParamType):
    """A pflag intSlice value: one port or a comma-separated list."""

    name = "port[,port...]"

    def convert(self, value: Any, param: click.Parameter | None, ctx: click.Context | None) -> str:
        text = str(value)
        parts = [part.strip() for part in text.split(",")]
        if not parts or any(not part.lstrip("-").isdigit() for part in parts):
            self.fail(f"{text!r} is not a port number (or a comma-separated list of them)", param, ctx)
        return text


class GatewayOption(click.Option):
    """A Click option that records the pflag type of the Go flag it mirrors."""

    def __init__(self, *args: Any, go_type: str, go_default: str, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self.go_type = go_type
        self.go_default = go_default


class GatewayCommand(click.Command):
    """A Click stub that hands its command line to ``defenseclaw-gateway``.

    Click parses the arguments (so usage errors, ``--help`` and the docs check
    behave), then the callback forwards the arguments exactly as typed.
    """

    def __init__(self, *args: Any, gateway_path: tuple[str, ...], **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self.gateway_path = gateway_path

    def parse_args(self, ctx: click.Context, args: list[str]) -> list[str]:
        ctx.meta[_RAW_ARGS_KEY] = tuple(args)
        return super().parse_args(ctx, _click_view(self, args))


_RAW_ARGS_KEY = "defenseclaw.sandbox.raw_args"

# The values a pflag bool flag takes after "=" (strconv.ParseBool).
_PFLAG_TRUE = frozenset({"1", "t", "T", "TRUE", "true", "True"})
_PFLAG_FALSE = frozenset({"0", "f", "F", "FALSE", "false", "False"})


def _click_view(command: click.Command, args: list[str]) -> list[str]:
    """Return *args* as Click should parse them.

    A Go bool flag also takes an explicit value (``--copy=false``,
    ``-y=true``), which a Click flag refuses: such a flag becomes the bare
    flag, or goes, as pflag reads it. A value pflag refuses stays for Click
    to refuse too. Only the check sees this view; the command forwards
    *args* as typed.
    """
    by_opt: dict[str, GatewayOption] = {}
    for param in command.params:
        if isinstance(param, GatewayOption):
            for opt in param.opts:
                by_opt[opt] = param
    out: list[str] = []
    takes_value = False
    for i, arg in enumerate(args):
        if takes_value:
            # The value of the option before it, whatever it looks like.
            out.append(arg)
            takes_value = False
            continue
        if arg == "--":
            out.extend(args[i:])
            break
        name, eq, value = arg.partition("=")
        param = by_opt.get(name) if arg.startswith("-") else None
        if param is not None and param.go_type == "bool" and eq:
            if value in _PFLAG_TRUE:
                out.append(name)
                continue
            if value in _PFLAG_FALSE:
                continue
        elif param is not None and param.go_type != "bool" and not eq:
            takes_value = True
        out.append(arg)
    return out


def _click_option(flag: _Flag) -> GatewayOption:
    decls = [f"--{flag.name}"]
    if flag.short:
        decls.append(f"-{flag.short}")
    kwargs: dict[str, Any] = {"help": flag.help, "hidden": flag.hidden}
    if flag.go_type == "bool":
        kwargs.update(is_flag=True, default=False)
    elif flag.go_type in {"stringArray", "stringSlice"}:
        kwargs.update(multiple=True, metavar=flag.metavar or None)
    elif flag.go_type == "intSlice":
        kwargs.update(multiple=True, type=_PortList(), metavar=flag.metavar or None)
    elif flag.go_type == "int":
        kwargs.update(type=click.INT, metavar=flag.metavar or None)
    elif flag.go_type == "uint64":
        kwargs.update(type=click.IntRange(min=0), metavar=flag.metavar or None)
    elif flag.go_type == "string":
        kwargs.update(type=click.STRING, metavar=flag.metavar or None)
    else:  # pragma: no cover - guarded by the manifest parity test
        raise ValueError(f"unsupported flag type {flag.go_type!r} for --{flag.name}")
    if flag.default and flag.go_type != "bool":
        kwargs.update(default=flag.default, show_default=True)
    # The pflag DefValue the manifest records: "false", "[]", or the literal.
    go_default = flag.default or {"bool": "false", "stringArray": "[]", "stringSlice": "[]", "intSlice": "[]"}.get(
        flag.go_type, ""
    )
    return GatewayOption(decls, go_type=flag.go_type, go_default=go_default, **kwargs)


def _click_argument(arg: _Arg) -> click.Argument:
    if arg.many:
        return click.Argument([arg.name], nargs=-1, required=arg.required)
    return click.Argument([arg.name], required=arg.required)


def _help_text(cmd: _Cmd) -> str:
    text = cmd.short + "."
    if cmd.long:
        text += "\n\n" + cmd.long
    if cmd.example:
        text += "\n\n\b\nExamples:\n" + "\n".join("  " + line for line in cmd.example.splitlines())
    return text


def _forward(ctx: click.Context, **_params: Any) -> NoReturn:
    command = ctx.command
    assert isinstance(command, GatewayCommand)
    raw = ctx.meta.get(_RAW_ARGS_KEY, ())
    exec_gateway(("sandbox", *command.gateway_path, *raw))


def exec_gateway(argv: Sequence[str]) -> NoReturn:
    """Replace this process with ``defenseclaw-gateway <argv>``."""
    from defenseclaw.gateway import GATEWAY_NOT_FOUND_MESSAGE, resolve_gateway_binary
    from defenseclaw.platform_support import host_os

    if host_os() == "windows":
        ux.echo(f"{ux._style('✗', fg='red', bold=True)} {UNSUPPORTED_PLATFORM_MESSAGE}", err=True)
        raise SystemExit(UNSUPPORTED_EXIT_CODE)
    binary = resolve_gateway_binary()
    if not binary:
        raise click.ClickException(GATEWAY_NOT_FOUND_MESSAGE)
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.flush()
        except (OSError, ValueError):
            pass
    try:
        _execv(binary, [binary, *argv])
    except OSError as exc:
        raise click.ClickException(f"could not start {binary}: {exc.strerror or exc}") from exc
    raise SystemExit(0)  # only reached when a test replaces _execv


def _build_command(cmd: _Cmd) -> click.Command:
    params: list[click.Parameter] = [_click_argument(arg) for arg in cmd.args]
    params += [_click_option(flag) for flag in cmd.flags]
    return GatewayCommand(
        cmd.path[-1],
        params=params,
        callback=click.pass_context(_forward),
        help=_help_text(cmd),
        short_help=cmd.short,
        gateway_path=cmd.path,
        no_args_is_help=False,
    )


def _build_group(cmd: _Cmd) -> click.Group:
    return click.Group(cmd.path[-1], help=_help_text(cmd), short_help=cmd.short)


@click.group()
def sandbox() -> None:
    """Run coding agents in NVIDIA OpenShell sandboxes (Linux and macOS only).

    Sandboxes run on Linux and on macOS with Apple silicon; Windows and WSL2
    are not supported. Run Claude Code, Codex and other hooks-only harnesses
    inside an NVIDIA OpenShell sandbox: the agent sees only your project
    folder (on Linux live, with secret files masked, git internals read-only
    and a snapshot for undo; on macOS, where sandboxes are OpenShell
    MicroVMs, a copy you pull the changes back from), reaches the web through
    DefenseClaw's egress proxy, and every tool call still goes through
    DefenseClaw.

    Start with "defenseclaw sandbox setup", then run "defenseclaw sandbox run
    claude" in a project folder.
    """


def _register(root: click.Group, commands: Sequence[_Cmd]) -> None:
    groups: dict[tuple[str, ...], click.Group] = {(): root}
    for cmd in commands:
        parent = groups[cmd.path[:-1]]
        is_group = any(other.path[:-1] == cmd.path for other in commands)
        node: click.Command = _build_group(cmd) if is_group else _build_command(cmd)
        parent.add_command(node)
        if is_group:
            assert isinstance(node, click.Group)
            groups[cmd.path] = node


_register(sandbox, SANDBOX_COMMANDS)
