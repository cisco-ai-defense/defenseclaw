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

"""Regression tests for lazy CLI subcommand dispatch and startup import hygiene."""

from __future__ import annotations

import copy
import json
import os
import subprocess
import sys
from pathlib import Path

import click
import pytest
from defenseclaw import __version__

CLI_ROOT = Path(__file__).resolve().parents[1]


def _run_python_probe(script: str) -> dict[str, object]:
    env = dict(os.environ)
    existing = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = f"{CLI_ROOT}{os.pathsep}{existing}" if existing else str(CLI_ROOT)
    result = subprocess.run(
        [sys.executable, "-c", script],
        capture_output=True,
        cwd=CLI_ROOT,
        env=env,
        text=True,
        timeout=60,
        check=False,
    )
    assert result.returncode == 0, f"probe failed (rc={result.returncode}):\nstdout={result.stdout}\nstderr={result.stderr}"
    return json.loads(result.stderr)


@pytest.mark.parametrize("flag", ["--help", "-h"])
def test_root_help_defers_all_subcommand_and_heavy_imports(flag: str) -> None:
    """``defenseclaw --help`` must list every command without importing subcommand modules."""
    script = (
        "import json, sys\n"
        f"sys.argv = ['defenseclaw', {flag!r}]\n"
        "from defenseclaw import entry\n"
        "code = 0\n"
        "try:\n"
        "    entry.main()\n"
        "except SystemExit as exc:\n"
        "    code = exc.code\n"
        "from defenseclaw.main import _LAZY_COMMANDS, cli\n"
        "loaded_cmds = sorted(m for m in sys.modules if m.startswith('defenseclaw.commands'))\n"
        "heavy_loaded = sorted(m for m in ('defenseclaw.config', 'defenseclaw.config_writer', "
        "'defenseclaw.logger', 'defenseclaw.observability.v8_config', "
        "'defenseclaw.platform_support', 'defenseclaw.inventory', "
        "'requests', 'yaml', 'textual') if m in sys.modules)\n"
        "sys.stderr.write(json.dumps({"
        "'code': code, "
        "'loaded_cmds': loaded_cmds, "
        "'heavy_loaded': heavy_loaded, "
        "'registered': sorted(cli.commands), "
        "'expected': sorted(_LAZY_COMMANDS)"
        "}))\n"
    )
    probe = _run_python_probe(script)
    assert probe["code"] == 0
    assert probe["loaded_cmds"] == []
    assert probe["heavy_loaded"] == []
    assert probe["registered"] == probe["expected"]


def test_subcommand_help_imports_only_target_command() -> None:
    """``defenseclaw status --help`` must not eagerly import unrelated heavy commands."""
    script = (
        "import json, sys\n"
        "sys.argv = ['defenseclaw', 'status', '--help']\n"
        "from defenseclaw import entry\n"
        "code = 0\n"
        "try:\n"
        "    entry.main()\n"
        "except SystemExit as exc:\n"
        "    code = exc.code\n"
        "loaded_cmds = sorted(m for m in sys.modules if m.startswith('defenseclaw.commands.'))\n"
        "sys.stderr.write(json.dumps({'code': code, 'loaded_cmds': loaded_cmds}))\n"
    )
    probe = _run_python_probe(script)
    assert probe["code"] == 0
    assert "defenseclaw.commands.cmd_status" in probe["loaded_cmds"]
    for forbidden in (
        "defenseclaw.commands.cmd_acp",
        "defenseclaw.commands.cmd_doctor",
        "defenseclaw.commands.cmd_guardrail",
        "defenseclaw.commands.cmd_init",
        "defenseclaw.commands.cmd_setup",
        "defenseclaw.commands.cmd_tui",
    ):
        assert forbidden not in probe["loaded_cmds"]


def test_entry_version_json_answers_without_importing_main_or_click() -> None:
    """``defenseclaw --version-json`` through entry.py must stay on the lightweight fast path."""
    script = (
        "import io, json, sys\n"
        "buf = io.StringIO()\n"
        "orig_stdout = sys.stdout\n"
        "sys.stdout = buf\n"
        "sys.argv = ['defenseclaw', '--version-json']\n"
        "from defenseclaw import entry\n"
        "code = 0\n"
        "try:\n"
        "    entry.main()\n"
        "except SystemExit as exc:\n"
        "    code = exc.code\n"
        "finally:\n"
        "    sys.stdout = orig_stdout\n"
        "loaded = sorted(m for m in sys.modules if m in ('click', 'defenseclaw.main') "
        "or m.startswith('defenseclaw.commands'))\n"
        "sys.stderr.write(json.dumps({'code': code, 'stdout': buf.getvalue(), 'loaded': loaded}))\n"
    )
    probe = _run_python_probe(script)
    assert probe["code"] == 0
    assert probe["loaded"] == []
    assert json.loads(str(probe["stdout"])) == {
        "schema_version": 1,
        "name": "defenseclaw-cli",
        "version": __version__,
    }


def test_lazy_registry_matches_loaded_commands_help_and_completion_byte_for_byte() -> None:
    """Every lazy command spec must match the loaded Click command's help, visibility, and completion."""
    script = (
        "import json, sys, click\n"
        "from click.testing import CliRunner\n"
        "from defenseclaw import main as main_mod\n"
        "from defenseclaw.main import _LAZY_COMMANDS, _LEGACY_ATTR_TO_COMMAND, cli\n"
        "runner = CliRunner()\n"
        "help80_lazy = runner.invoke(cli, ['--help'], prog_name='defenseclaw', terminal_width=80).output\n"
        "help120_lazy = runner.invoke(cli, ['--help'], prog_name='defenseclaw', terminal_width=120).output\n"
        "ctx = click.Context(cli, info_name='defenseclaw')\n"
        "comp_lazy = {p: [(i.value, i.help) for i in cli.shell_complete(ctx, p)] for p in ('', 's', '--')}\n"
        "loaded_before = sorted(m for m in sys.modules if m.startswith('defenseclaw.commands'))\n"
        "mismatches = []\n"
        "for name, spec in _LAZY_COMMANDS.items():\n"
        "    cmd = cli.commands[name]\n"
        "    if cmd.get_short_help_str() != spec.short_help:\n"
        "        mismatches.append((name, 'short_help', spec.short_help, cmd.get_short_help_str()))\n"
        "    if bool(cmd.hidden) != spec.hidden:\n"
        "        mismatches.append((name, 'hidden', spec.hidden, bool(cmd.hidden)))\n"
        "    if cmd.deprecated:\n"
        "        mismatches.append((name, 'deprecated', False, cmd.deprecated))\n"
        "    if getattr(main_mod, spec.attr) is not cmd:\n"
        "        mismatches.append((name, 'attr_identity', spec.attr, 'not identical'))\n"
        "help80_eager = runner.invoke(cli, ['--help'], prog_name='defenseclaw', terminal_width=80).output\n"
        "help120_eager = runner.invoke(cli, ['--help'], prog_name='defenseclaw', terminal_width=120).output\n"
        "comp_eager = {p: [(i.value, i.help) for i in cli.shell_complete(ctx, p)] for p in ('', 's', '--')}\n"
        "sys.stderr.write(json.dumps({"
        "'loaded_before': loaded_before, "
        "'mismatches': mismatches, "
        "'help80_same': help80_lazy == help80_eager, "
        "'help120_same': help120_lazy == help120_eager, "
        "'comp_same': comp_lazy == comp_eager, "
        "'count': len(_LAZY_COMMANDS)"
        "}))\n"
    )
    probe = _run_python_probe(script)
    assert probe["loaded_before"] == []
    assert probe["mismatches"] == []
    assert probe["help80_same"] is True
    assert probe["help120_same"] is True
    assert probe["comp_same"] is True
    assert probe["count"] >= 30


def test_lazy_command_map_mutations_deepcopy_and_legacy_getattr() -> None:
    """``_LazyCommandMap`` must preserve dict mutation, deepcopy, and ``main.__getattr__`` contracts."""
    from defenseclaw import main as main_mod
    from defenseclaw.main import _LAZY_COMMANDS, _LazyCommandMap, cli

    fresh = _LazyCommandMap(_LAZY_COMMANDS)
    assert len(fresh) == len(_LAZY_COMMANDS)
    assert "status" in fresh
    assert set(fresh) == set(_LAZY_COMMANDS)
    assert not fresh.is_loaded("status")

    @click.command("probe-cmd", short_help="Probe command.")
    def probe_cmd() -> None:
        pass

    fresh["probe-cmd"] = probe_cmd
    assert "probe-cmd" in fresh
    assert fresh["probe-cmd"] is probe_cmd
    assert fresh.pop("probe-cmd") is probe_cmd
    assert "probe-cmd" not in fresh

    # Removing an unloaded spec hides it cleanly without importing its module.
    del fresh["version"]
    assert "version" not in fresh
    assert not fresh.is_loaded("version")
    with pytest.raises(KeyError):
        _ = fresh["version"]

    # Deepcopy of cli materializes cleanly for tree walkers like check_docs_cli_commands.
    cloned = copy.deepcopy(cli)
    assert isinstance(cloned.commands, dict)
    assert set(cloned.commands) == set(cli.commands)

    # Nonexistent attributes still raise AttributeError on defenseclaw.main.
    with pytest.raises(AttributeError):
        _ = main_mod.definitely_not_a_real_command_attr  # type: ignore[attr-defined]


def test_gateway_verb_hint_works_without_loading_subcommands() -> None:
    """``defenseclaw stop`` still points at ``defenseclaw-gateway stop`` lazily."""
    script = (
        "import json, sys\n"
        "from click.testing import CliRunner\n"
        "from defenseclaw.main import cli\n"
        "res = CliRunner().invoke(cli, ['stop'], prog_name='defenseclaw')\n"
        "loaded_cmds = sorted(m for m in sys.modules if m.startswith('defenseclaw.commands'))\n"
        "sys.stderr.write(json.dumps({'rc': res.exit_code, 'out': res.output, 'loaded_cmds': loaded_cmds}))\n"
    )
    probe = _run_python_probe(script)
    assert probe["rc"] == 2
    assert "defenseclaw-gateway stop" in str(probe["out"])
    assert probe["loaded_cmds"] == []


def test_acp_catalog_loads_packaged_json_without_importing_inventory_package() -> None:
    """Reading ``acp_catalog`` exports must not pull in ``defenseclaw.inventory`` or ``config``."""
    script = (
        "import sys\n"
        "import defenseclaw.acp_catalog as catalog\n"
        "after_import = sorted(m for m in ('defenseclaw.inventory', 'defenseclaw.config', 'json', 'importlib.resources') if m in sys.modules)\n"
        "clients = catalog.ACP_CLIENT_IDS\n"
        "agents = catalog.ACP_AGENT_IDS\n"
        "entry_points = catalog.ACP_AGENT_ENTRY_POINTS\n"
        "notice = catalog.own_tools_notice('hermes')\n"
        "after_access = sorted(m for m in ('defenseclaw.inventory', 'defenseclaw.config') if m in sys.modules)\n"
        "import json\n"
        "sys.stderr.write(json.dumps({"
        "'after_import': after_import, "
        "'after_access': after_access, "
        "'clients': list(clients), "
        "'agent_count': len(agents), "
        "'entry_count': len(entry_points), "
        "'has_notice': bool(notice)"
        "}))\n"
    )
    probe = _run_python_probe(script)
    assert probe["after_import"] == []
    assert probe["after_access"] == []
    assert set(probe["clients"]) == {"zed", "jetbrains"}
    assert int(probe["agent_count"]) > 0
    assert probe["agent_count"] == probe["entry_count"]
    assert probe["has_notice"] is True


def test_handle_cli_exception_preserves_exit_codes_and_reraises_unknown() -> None:
    """Deferred exception handling in ``main.py`` preserves exit codes and re-raises unknown errors."""
    from defenseclaw.config_writer import ConfigWriteError, ManagedConfigWriteError
    from defenseclaw.main import _handle_cli_exception

    with pytest.raises(SystemExit) as managed_exc:
        _handle_cli_exception(ManagedConfigWriteError("managed host refused write"))
    assert managed_exc.value.code == 3

    with pytest.raises(SystemExit) as write_exc:
        _handle_cli_exception(ConfigWriteError("invalid candidate"))
    assert write_exc.value.code == 1

    # Unhandled exception returns None so ``main()`` executes bare ``raise`` preserving traceback.
    assert _handle_cli_exception(RuntimeError("unexpected")) is None
