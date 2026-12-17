"""Windows-native connector Doctor hook validation regressions."""

from __future__ import annotations

import base64
import contextlib
import hashlib
import io
import json
import ntpath
import os
import re
import shlex
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import defenseclaw.doctor_hooks as doctor_hooks
import yaml
from defenseclaw.hook_integrity import CLAUDE_LAUNCHER_GUARD_WORDS, _read_agent_config

try:
    import tomllib
except ModuleNotFoundError:  # pragma: no cover - Python 3.10
    import tomli as tomllib

from defenseclaw.commands import cmd_doctor
from defenseclaw.commands.cmd_doctor import (
    _check_claudecode_hooks,
    _check_codex_hooks,
    _check_devin_hooks,
    _check_hook_contract_lock,
    _DoctorResult,
)
from defenseclaw.doctor_hooks import (
    _CLAUDE_REQUIRED_HOOKS,
    WindowsHookCheck,
    _codex_command_hook_hash,
    _codex_hook_state_key_source,
    _codex_policy_executable,
    _codex_trusted_hash,
    _commands_from_hooks,
    _inspect_codex_effective_hook_policy,
    _InspectionError,
    _packaged_windows_install_root,
    _read_claude_registry_policy,
    _split_windows,
    _validate_antigravity_hook_matrix,
    _validate_codex_hook_contract,
    resolve_windows_command,
    validate_windows_hook_registration,
)
from defenseclaw.winquote import powershell_literal_before_typographic_quotes, powershell_literal_body

from tests.os_view import os_view


def _decoded_bridge(command: str) -> str:
    return base64.b64decode(command.rsplit(" ", 1)[1]).decode("utf-16-le")


class WindowsHookDoctorTests(unittest.TestCase):
    def test_codex_bom_config_is_read_by_hook_inspectors(self) -> None:
        with tempfile.TemporaryDirectory() as root:
            path = Path(root, "config.toml")
            path.write_bytes(b"\xef\xbb\xbf# user comment\n[features]\nhooks = true\n")
            self.assertTrue(doctor_hooks._read_config(str(path), "codex")["features"]["hooks"])
            self.assertTrue(_read_agent_config(path)["features"]["hooks"])

    def test_linked_hook_registration_file_names_the_fix_before_setup(self) -> None:
        # GAP-0034: setup refuses a linked settings file on Windows, so doctor's
        # repair step must say to replace the link first.
        with tempfile.TemporaryDirectory() as root:
            target = Path(root, "real-settings.json")
            target.write_text("{}\n", encoding="utf-8")
            link = Path(root, "settings.json")
            try:
                os.symlink(target, link)
            except (OSError, NotImplementedError) as exc:
                self.skipTest(f"cannot create a symlink here: {exc}")
            with self.assertRaises(doctor_hooks._InspectionError) as raised:
                doctor_hooks._read_config(str(link), "claudecode")
            self.assertEqual(raised.exception.state, "foreign")
            self.assertIn(str(link), raised.exception.detail)
            self.assertIn("replace the link with the regular file it points to first", raised.exception.detail)

    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory(prefix="doctor-win-hooks-")
        # The version row probes the agent it finds; a real one on the PATH of this host must not be run.
        candidates = patch("defenseclaw.inventory.agent_discovery._binary_candidates_for_agent", return_value=())
        candidates.start()
        self.addCleanup(candidates.stop)
        self.root = Path(self.temp.name)
        self.profile = self.root / "Disposable Profile"
        self.install = self.profile / "DefenseClaw Install"
        self.data = self.profile / ".defenseclaw"
        self.install.mkdir(parents=True)
        self.data.mkdir()
        self.cfg = MagicMock()
        self.cfg.data_dir = str(self.data)
        self.policy_inspector = patch(
            "defenseclaw.doctor_hooks._codex_effective_policy_inspector",
            return_value=(False, "test effective requirements"),
        )
        self.policy_inspector_mock = self.policy_inspector.start()
        self.addCleanup(self.policy_inspector.stop)

    def tearDown(self) -> None:
        self.temp.cleanup()

    @unittest.skipUnless(os.name == "nt", "Windows Known Folder contract")
    def test_claude_managed_paths_use_program_files_known_folder(self) -> None:
        trusted = self.root / "Trusted Program Files"
        attacker = self.root / "Attacker Program Files"
        with (
            patch.dict(os.environ, {"ProgramFiles": str(attacker)}),
            patch(
                "defenseclaw.doctor_hooks._windows_known_folder_path",
                return_value=str(trusted),
            ),
        ):
            paths = doctor_hooks._default_claude_managed_settings_paths()

        self.assertEqual(paths, (str(trusted / "ClaudeCode" / "managed-settings.json"),))

    @unittest.skipUnless(os.name == "nt", "Windows Known Folder contract")
    def test_claude_managed_paths_fail_closed_without_known_folder(self) -> None:
        with patch("defenseclaw.doctor_hooks._windows_known_folder_path", return_value=""):
            with self.assertRaisesRegex(_InspectionError, "trusted Windows Program Files"):
                doctor_hooks._default_claude_managed_settings_paths()

    @unittest.skipUnless(os.name == "nt", "Windows Known Folder contract")
    def test_known_folder_lookup_ignores_process_profile_overrides(self) -> None:
        folder_id = "f1b32785-6fba-4fcf-9d55-7b8e7f157091"
        expected = doctor_hooks._windows_known_folder_path(folder_id)
        self.assertTrue(expected)

        spoofed = str(self.root / "spoofed-local-app-data")
        with patch.dict(
            os.environ,
            {"LOCALAPPDATA": spoofed, "USERPROFILE": str(self.root / "spoofed-profile")},
        ):
            observed = doctor_hooks._windows_known_folder_path(folder_id)

        self.assertEqual(os.path.normcase(observed), os.path.normcase(expected))

    @unittest.skipUnless(os.name == "nt", "Windows system directory contract")
    def test_system_powershell_lookup_ignores_mutable_windows_environment(self) -> None:
        expected = doctor_hooks._windows_system_powershell_path()
        self.assertTrue(expected)

        with patch.dict(
            os.environ,
            {
                "SYSTEMROOT": str(self.root / "spoofed-windows"),
                "WINDIR": str(self.root / "spoofed-windows"),
                "PATH": str(self.root / "spoofed-path"),
            },
        ):
            observed = doctor_hooks._windows_system_powershell_path()

        self.assertEqual(ntpath.normcase(observed), ntpath.normcase(expected))

    def _runtime(self, name: str = "defenseclaw-hook.exe", body: bytes | None = None) -> Path:
        path = self.install / name
        if body is None:
            body = b"MZfixture" if name.endswith(".exe") else b"rem defenseclaw-managed-hook v6\r\n"
        path.write_bytes(body)
        return path

    @staticmethod
    def _encoded_hook_command(
        runtime: Path,
        connector: str = "codex",
        *,
        event: str = "",
        contract: str = "",
        legacy: bool = False,
        unqualified: bool = False,
        start_process: bool = False,
        constrained_fail_open: bool = False,
        start_answer: str = "",
    ) -> str:
        literal = powershell_literal_body(str(runtime))
        if legacy + unqualified + start_process + constrained_fail_open + bool(start_answer) > 1:
            raise ValueError("launcher fixture flags are mutually exclusive")
        arguments = ["hook", "--connector", connector]
        if event:
            arguments += ["--event", event]
        if contract:
            arguments += ["--hook-contract", contract]
        if legacy:
            script = (
                "$ErrorActionPreference='Stop'; "
                "$env:NoDefaultCurrentDirectoryInExePath='1'; "
                f"& '{literal}' hook --connector {connector}; exit $LASTEXITCODE"
            )
        elif not (unqualified or start_process) and connector != "devin":
            # The gateway's windowsAwaitedHookStatements form; bridges rendered
            # before the Constrained Language fail-closed exit lack it.
            quoted = " ".join(f"'{argument}'" for argument in arguments)
            fail_closed = "" if constrained_fail_open else "if ($null -eq $LASTEXITCODE) { exit 1 }; "
            start = "$hookProcess=[System.Diagnostics.Process]::Start($hookStart); "
            end = "exit $hookProcess.ExitCode"
            if start_answer:
                # The per-user bridge since 1.0.9 answers a launcher that
                # cannot start (rel-1-0-6 GAP-0676).
                fail_closed = f"if ($null -eq $LASTEXITCODE -or $LASTEXITCODE -lt 0) {{ {start_answer} }}; "
                start = f"try {{ $hookProcess=[System.Diagnostics.Process]::Start($hookStart) }} catch {{ {start_answer} }}; "
                end = f"if ($hookProcess.ExitCode -lt 0) {{ {start_answer} }}; exit $hookProcess.ExitCode"
            script = (
                "$ErrorActionPreference='Stop'; "
                "$env:NoDefaultCurrentDirectoryInExePath='1'; "
                "if ($ExecutionContext.SessionState.LanguageMode -ne 'FullLanguage') { "
                f"$ErrorActionPreference='Continue'; & '{literal}' {quoted} "
                f"| Microsoft.PowerShell.Core\\Out-Host; {fail_closed}exit $LASTEXITCODE }}; "
                f"$hookStart=[System.Diagnostics.ProcessStartInfo]::new('{literal}','{' '.join(arguments)}'); "
                "$hookStart.UseShellExecute=$false; "
                "$hookStart.RedirectStandardError=$true; "
                + start
                + "$hookProcess.StandardError.BaseStream.CopyTo([Console]::OpenStandardError()); "
                "$hookProcess.WaitForExit(); "
                + end
            )
        else:
            start_process = "Start-Process" if unqualified else r"Microsoft.PowerShell.Management\Start-Process"
            event_args = f",'--event','{event}'" if event else ""
            contract_args = f",'--hook-contract','{contract}'" if contract else ""
            script = (
                "$ErrorActionPreference='Stop'; "
                "$env:NoDefaultCurrentDirectoryInExePath='1'; "
                f"$hookProcess={start_process} -FilePath '{literal}' "
                f"-ArgumentList @('hook','--connector','{connector}'{event_args}{contract_args}) "
                "-NoNewWindow -Wait -PassThru; exit $hookProcess.ExitCode"
            )
        encoded = base64.b64encode(script.encode("utf-16-le")).decode("ascii")
        outer = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
        if connector == "devin":
            outer = "'" + outer.replace("\\", "/") + "'"
        return (
            f"{outer} -NoLogo -NoProfile -NonInteractive -EncodedCommand {encoded}"
        )

    @staticmethod
    def _bind_codex_fixture_command(command: str, event: str, contract: str) -> str:
        """Bind a current fixture while preserving legacy/malformed shapes."""

        value = command.strip()
        parts = _split_windows(value)
        lowered = [part.casefold() for part in parts]
        if "-encodedcommand" in lowered:
            encoded_index = lowered.index("-encodedcommand")
            if encoded_index + 1 != len(parts) - 1:
                return command
            try:
                script = base64.b64decode(parts[encoded_index + 1], validate=True).decode("utf-16-le")
            except (ValueError, UnicodeError):
                return command
            needle = "@('hook','--connector','codex')"
            awaited = ("'hook' '--connector' 'codex' |", ",'hook --connector codex')")
            if needle in script:
                script = script.replace(
                    needle,
                    "@('hook','--connector','codex',"
                    f"'--event','{event}','--hook-contract','{contract}')",
                    1,
                )
            elif all(part in script for part in awaited):
                script = script.replace(
                    awaited[0],
                    f"'hook' '--connector' 'codex' '--event' '{event}' '--hook-contract' '{contract}' |",
                    1,
                ).replace(
                    awaited[1],
                    f",'hook --connector codex --event {event} --hook-contract {contract}')",
                    1,
                )
            else:
                return command
            parts[encoded_index + 1] = base64.b64encode(script.encode("utf-16-le")).decode("ascii")
            return subprocess.list2cmdline(parts)

        suffix = "hook --connector codex"
        if value.endswith(suffix):
            return (
                value
                + f" --event {event} --hook-contract {contract}"
            )
        return command

    def test_antigravity_mixed_schema_binds_every_official_event(self) -> None:
        runtime = self._runtime()
        document: dict[str, object] = {}
        for event in ("PreInvocation", "PreToolUse", "PostToolUse", "PostInvocation", "Stop"):
            handler = {
                "type": "command",
                "command": self._encoded_hook_command(runtime, "antigravity", event=event),
                "timeout": 30,
            }
            entries: list[object]
            if event in {"PreToolUse", "PostToolUse"}:
                entries = [{"matcher": "*", "hooks": [handler]}]
            else:
                entries = [handler]
            document[f"defenseclaw-antigravity-{event.lower()}"] = {event: entries}

        commands = _validate_antigravity_hook_matrix(document)
        self.assertEqual(len(commands), 5)

        malformed = json.loads(json.dumps(document))
        malformed["defenseclaw-antigravity-stop"]["Stop"] = [  # type: ignore[index]
            {"matcher": "*", "hooks": []}
        ]
        with self.assertRaisesRegex(_InspectionError, "direct handler"):
            _validate_antigravity_hook_matrix(malformed)

        disabled = json.loads(json.dumps(document))
        disabled["defenseclaw-antigravity-pretooluse"]["enabled"] = False  # type: ignore[index]
        with self.assertRaisesRegex(_InspectionError, "disabled"):
            _validate_antigravity_hook_matrix(disabled)

        extra_event = json.loads(json.dumps(document))
        extra_event["defenseclaw-antigravity-pretooluse"]["FutureEvent"] = [  # type: ignore[index]
            {
                "type": "command",
                "command": self._encoded_hook_command(
                    runtime,
                    "antigravity",
                    event="PreToolUse",
                ),
                "timeout": 30,
            }
        ]
        with self.assertRaisesRegex(_InspectionError, "unexpected Antigravity event"):
            _validate_antigravity_hook_matrix(extra_event)

        aliased = json.loads(json.dumps(document))
        aliased["operator-copy"] = aliased["defenseclaw-antigravity-pretooluse"]
        with self.assertRaisesRegex(_InspectionError, "operator-copy"):
            _validate_antigravity_hook_matrix(aliased)

    def test_antigravity_repair_guidance_uses_public_setup(self) -> None:
        detail = doctor_hooks._repair_detail("antigravity", "registration drifted")

        self.assertEqual(
            detail,
            "registration drifted; run `defenseclaw setup antigravity --yes --restart` "
            "to repair the native registration",
        )

    def test_antigravity_rejects_non_system_outer_powershell(self) -> None:
        runtime = self._runtime()
        trusted = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
        command = self._encoded_hook_command(
            runtime,
            "antigravity",
            event="PreToolUse",
        )
        with patch(
            "defenseclaw.doctor_hooks._windows_system_powershell_path",
            return_value=trusted,
        ):
            target, args, kind = doctor_hooks._command_target(command, "antigravity")
            self.assertEqual(target, str(runtime))
            self.assertEqual(
                args,
                ["hook", "--connector", "antigravity", "--event", "PreToolUse"],
            )
            self.assertEqual(kind, "direct")
            for replacement in (
                "powershell.exe",
                "pwsh.exe",
                r"C:\Users\Public\powershell.exe",
            ):
                with self.subTest(replacement=replacement):
                    tampered = command.replace(trusted, replacement, 1)
                    with self.assertRaisesRegex(
                        _InspectionError,
                        "trusted system Windows PowerShell",
                    ):
                        doctor_hooks._command_target(tampered, "antigravity")
            for tampered in (
                "& " + command,
                "set NoDefaultCurrentDirectoryInExePath=1&& " + command,
                command.replace(trusted, f'"{trusted}"', 1),
            ):
                with self.subTest(tampered=tampered[:48]):
                    with self.assertRaisesRegex(
                        _InspectionError,
                        "exact native outer command form",
                    ):
                        doctor_hooks._command_target(tampered, "antigravity")

    def test_antigravity_accepts_packaged_per_user_hook(self) -> None:
        runtime = self._runtime("defenseclaw-hook.exe")
        document: dict[str, object] = {}
        for event in ("PreInvocation", "PreToolUse", "PostToolUse", "PostInvocation", "Stop"):
            handler = {
                "type": "command",
                "command": self._encoded_hook_command(runtime, "antigravity", event=event),
                "timeout": 30,
            }
            entries: list[object]
            if event in {"PreToolUse", "PostToolUse"}:
                entries = [{"matcher": "*", "hooks": [handler]}]
            else:
                entries = [handler]
            document[f"defenseclaw-antigravity-{event.lower()}"] = {event: entries}
        config = self.profile / ".gemini" / "config" / "hooks.json"
        config.parent.mkdir(parents=True)
        config.write_text(json.dumps(document), encoding="utf-8")
        self._lock("antigravity", config, version="v8")

        check = self._validate("antigravity", config)

        self.assertEqual(check.state, "healthy", check.detail)
        self.assertIn(f"target={runtime}", check.detail)

    def test_antigravity_rejects_managed_cmd_instead_of_protected_pe(self) -> None:
        runtime = self._runtime("defenseclaw-hook.cmd")
        document: dict[str, object] = {}
        for event in ("PreInvocation", "PreToolUse", "PostToolUse", "PostInvocation", "Stop"):
            handler = {
                "type": "command",
                "command": self._encoded_hook_command(runtime, "antigravity", event=event),
                "timeout": 30,
            }
            entries: list[object]
            if event in {"PreToolUse", "PostToolUse"}:
                entries = [{"matcher": "*", "hooks": [handler]}]
            else:
                entries = [handler]
            document[f"defenseclaw-antigravity-{event.lower()}"] = {event: entries}
        config = self.profile / ".gemini" / "config" / "hooks.json"
        config.parent.mkdir(parents=True)
        config.write_text(json.dumps(document), encoding="utf-8")
        self._lock("antigravity", config, version="v8")

        check = self._validate("antigravity", config, pathext=".EXE;.CMD")

        self.assertEqual(check.state, "foreign", check.detail)
        self.assertIn("protected native defenseclaw-hook.exe PE target", check.detail)

    def test_antigravity_validates_active_stable_runtime_digests(self) -> None:
        local_app_data = self.root / "Local AppData"
        runtime_root = local_app_data / "DefenseClaw" / "HookRuntime"
        launcher = runtime_root / "defenseclaw-hook.exe"
        full_hook = self.install / "bin" / "defenseclaw-hook.exe"
        gateway = self.install / "bin" / "defenseclaw-gateway.exe"
        runtime_root.mkdir(parents=True)
        full_hook.parent.mkdir(parents=True)
        launcher_bytes = b"MZ-stable-trampoline"
        full_hook_bytes = b"MZ-installed-full-hook"
        gateway_bytes = b"MZ-installed-gateway"
        launcher.write_bytes(launcher_bytes)
        full_hook.write_bytes(full_hook_bytes)
        gateway.write_bytes(gateway_bytes)

        state_path = runtime_root / "hook-runtime-state.json"
        state = {
            "schema_version": 2,
            "status": "active",
            "runtime_root": str(runtime_root),
            "launcher_path": str(launcher),
            "launcher_sha256": hashlib.sha256(launcher_bytes).hexdigest(),
            "launcher_kind": "trampoline",
            "hook_path": str(full_hook),
            "hook_sha256": hashlib.sha256(full_hook_bytes).hexdigest(),
            "data_root": str(self.data),
            "gateway_path": str(gateway),
            "gateway_sha256": hashlib.sha256(gateway_bytes).hexdigest(),
            "transaction_id": "0" * 32,
        }
        state_path.write_text(json.dumps(state), encoding="utf-8")

        document: dict[str, object] = {}
        for event in ("PreInvocation", "PreToolUse", "PostToolUse", "PostInvocation", "Stop"):
            handler = {
                "type": "command",
                "command": self._encoded_hook_command(launcher, "antigravity", event=event),
                "timeout": 30,
            }
            entries: list[object]
            if event in {"PreToolUse", "PostToolUse"}:
                entries = [{"matcher": "*", "hooks": [handler]}]
            else:
                entries = [handler]
            document[f"defenseclaw-antigravity-{event.lower()}"] = {event: entries}
        config = self.profile / ".gemini" / "config" / "hooks.json"
        config.parent.mkdir(parents=True)
        config.write_text(json.dumps(document), encoding="utf-8")
        self._lock("antigravity", config, version="v8")

        with (
            patch(
                "defenseclaw.doctor_hooks._windows_known_folder_path",
                return_value=str(local_app_data),
            ),
            patch("defenseclaw.inventory.agent_discovery._windows_acl_write_error", return_value=None),
        ):
            healthy = self._validate("antigravity", config)
            self.assertEqual(healthy.state, "healthy", healthy.detail)
            self.assertIn("runtime_state=active schema=2", healthy.detail)

            full_hook.write_bytes(b"MZ-tampered-full-hook")
            tampered_hook = self._validate("antigravity", config)
            self.assertEqual(tampered_hook.state, "stale", tampered_hook.detail)
            self.assertIn("full hook digest", tampered_hook.detail)
            full_hook.write_bytes(full_hook_bytes)

            launcher.write_bytes(b"MZ-tampered-trampoline")
            tampered_launcher = self._validate("antigravity", config)
            self.assertEqual(tampered_launcher.state, "stale", tampered_launcher.detail)
            self.assertIn("launcher digest", tampered_launcher.detail)
            launcher.write_bytes(launcher_bytes)

            state["status"] = "disabled"
            state_path.write_text(json.dumps(state), encoding="utf-8")
            disabled = self._validate("antigravity", config)
            self.assertEqual(disabled.state, "stale", disabled.detail)
            self.assertIn("not active", disabled.detail)

    def test_antigravity_contract_check_fails_for_managed_cmd_runtime(self) -> None:
        runtime = self._runtime("defenseclaw-hook.cmd")
        document: dict[str, object] = {}
        for event in ("PreInvocation", "PreToolUse", "PostToolUse", "PostInvocation", "Stop"):
            handler = {
                "type": "command",
                "command": self._encoded_hook_command(runtime, "antigravity", event=event),
                "timeout": 30,
            }
            entries: list[object]
            if event in {"PreToolUse", "PostToolUse"}:
                entries = [{"matcher": "*", "hooks": [handler]}]
            else:
                entries = [handler]
            document[f"defenseclaw-antigravity-{event.lower()}"] = {event: entries}
        config = self.profile / ".gemini" / "config" / "hooks.json"
        config.parent.mkdir(parents=True)
        config.write_text(json.dumps(document), encoding="utf-8")

        result, output = self._contract_check("antigravity", config)

        self.assertEqual(result.passed, 0, output)
        self.assertEqual(result.failed, 1, output)
        self.assertIn("protected native defenseclaw-hook.exe PE target", output)

    def test_antigravity_windows_fallback_uses_official_hooks_home(self) -> None:
        hooks_home = self.profile / ".gemini" / "config"
        expected = hooks_home / "hooks.json"
        sentinel = MagicMock()
        with (
            patch("defenseclaw.commands.cmd_doctor._hook_health_paths_from_lock", return_value=[]),
            patch(
                "defenseclaw.commands.cmd_doctor.connector_home",
                return_value=str(hooks_home),
            ),
            patch(
                "defenseclaw.commands.cmd_doctor.validate_windows_hook_registration",
                return_value=sentinel,
            ) as validator,
        ):
            observed = cmd_doctor._windows_native_hook_check(
                self.cfg,
                "antigravity",
                install_root=str(self.install),
                search_path="",
                pathext=".EXE",
            )

        self.assertIs(observed, sentinel)
        self.assertEqual(validator.call_args.kwargs["config_path"], str(expected))

    def _lock(
        self,
        connector: str,
        config: Path,
        *,
        version: str = "v6",
        contract: str | None = None,
        runtime_paths: list[str] | None = None,
    ) -> None:
        if contract is None:
            contract = {
                "antigravity": "antigravity-hooks-v2",
                "codex": "codex-hooks-v1",
                "claudecode": "claudecode-hooks-v1",
                "hermes": "hermes-hooks-v2",
                "devin": "devin-hooks-v1",
            }[connector]
        normalized_agent_version = {
            "codex-hooks-v1": "0.124.0",
            "codex-hooks-v2": "0.129.0",
            "codex-hooks-v3": "0.133.0",
            "codex-hooks-v3-generic": "0.135.0",
            "codex-hooks-v4": "0.145.0",
            "claudecode-hooks-v1": "2.1.154",
            "claudecode-hooks-v2": "2.1.219",
            "devin-hooks-v1": "3000.4.25",
            "hermes-hooks-v1": "0.19.0",
            # 0.19.0-0.21.0 carry the TUI warning on the host (GAP-0978).
            "hermes-hooks-v2": "0.21.1",
            "antigravity-hooks-v2": "1.1.8",
        }[contract]
        locations = {"hook_config_paths": [str(config)]}
        if runtime_paths is not None:
            locations["hook_script_paths"] = runtime_paths
        (self.data / "hook_contract_lock.json").write_text(
            json.dumps(
                {
                    "version": 2,
                    "connectors": {
                        connector: {
                            "contract_id": contract,
                            "compatibility_status": "known",
                            "raw_agent_version": normalized_agent_version,
                            "normalized_agent_version": normalized_agent_version,
                            "hook_script_version": version,
                            "locations": locations,
                        }
                    },
                }
            ),
            encoding="utf-8",
        )

    def _devin_config(self, *, foreign: bool = False) -> tuple[Path, Path]:
        runtime = self._runtime()
        command = self._encoded_hook_command(runtime, "devin")
        events: dict[str, list[dict[str, object]]] = {}
        for event in doctor_hooks._DEVIN_EVENTS:
            groups: list[dict[str, object]] = [
                {
                    "matcher": "",
                    "hooks": [{"type": "command", "command": command, "timeout": 10}],
                }
            ]
            if foreign and event == "PreToolUse":
                groups.insert(
                    0,
                    {
                        "matcher": "vendor",
                        "hooks": [{"type": "command", "command": r"C:\Vendor\hook.exe"}],
                        "vendor": {"keep": True},
                    },
                )
            events[event] = groups
        config = self.profile / "AppData" / "Roaming" / "devin" / "config.json"
        config.parent.mkdir(parents=True, exist_ok=True)
        config.write_text(json.dumps({"hooks": events, "foreign_top_level": {"keep": True}}), encoding="utf-8")
        self._lock("devin", config)
        return config, runtime

    def _config(
        self,
        connector: str,
        command: str,
        *,
        extra_command: str = "",
        windows_command: str | None = None,
        codex_features: bool = True,
        codex_managed: bool = False,
        codex_contract: str = "codex-hooks-v1",
        claude_contract: str = "claudecode-hooks-v1",
    ) -> Path:
        if connector == "codex":
            path = self.profile / ".codex" / ("managed_config.toml" if codex_managed else "config.toml")
            path.parent.mkdir(exist_ok=True)
            selected_windows = windows_command or command
            escaped_extra = extra_command.replace("\\", "\\\\").replace('"', '\\"')
            rows: list[str] = []
            trust_rows: list[tuple[str, str]] = []
            state_source = _codex_hook_state_key_source(str(path))
            for event, (event_key, matcher, timeout) in doctor_hooks._codex_hook_specs(codex_contract).items():
                generic_command = self._bind_codex_fixture_command(
                    command,
                    event,
                    codex_contract,
                )
                native_command = self._bind_codex_fixture_command(
                    selected_windows,
                    event,
                    codex_contract,
                )
                escaped = generic_command.replace("\\", "\\\\").replace('"', '\\"')
                escaped_windows = native_command.replace("\\", "\\\\").replace('"', '\\"')
                matcher_text = "" if matcher is None else f'matcher = "{matcher}", '
                groups = (
                    f'{event} = [{{ {matcher_text}hooks = [{{ type = "command", '
                    f'command = "{escaped}", command_windows = "{escaped_windows}", timeout = {timeout} }}] }}'
                )
                managed_handler = {
                    "type": "command",
                    "command": generic_command,
                    "command_windows": native_command,
                    "timeout": timeout,
                }
                state_key = f"{state_source}:{event_key}:0:0"
                trust_rows.append((state_key, _codex_command_hook_hash(event_key, matcher, managed_handler)))
                if event == "PostToolUse" and escaped_extra:
                    groups += f', {{ hooks = [{{ type = "command", command = "{escaped_extra}", timeout = 30 }}] }}'
                rows.append(groups + "]")
            if not codex_managed:
                rows.extend(
                    [
                        "",
                        "[hooks.state]",
                        *(
                            f"{json.dumps(key)} = {{ trusted_hash = {json.dumps(trusted_hash)} }}"
                            for key, trusted_hash in trust_rows
                        ),
                    ]
                )
            path.write_text(
                (("[features]\nhooks = true\n\n" if codex_features else "") + "[hooks]\n") + "\n".join(rows) + "\n",
                encoding="utf-8",
            )
        elif connector == "hermes":
            path = self.profile / "AppData" / "Local" / "hermes" / "config.yaml"
            path.parent.mkdir(parents=True, exist_ok=True)
            events: dict[str, object] = {}
            for event, matcher in doctor_hooks._HERMES_REQUIRED_HOOKS.items():
                entry: dict[str, object] = {"command": command, "timeout": 30}
                if matcher is not None:
                    entry["matcher"] = matcher
                events[event] = [entry]
            if extra_command:
                assert isinstance(events["post_tool_call"], list)
                events["post_tool_call"].append({"command": extra_command, "timeout": 30, "matcher": ".*"})
            path.write_text(
                yaml.safe_dump({"hooks_auto_accept": False, "hooks": events}, sort_keys=False),
                encoding="utf-8",
            )
            (path.parent / "shell-hooks-allowlist.json").write_text(
                json.dumps(
                    {
                        "approvals": [
                            {"event": event, "command": command}
                            for event in doctor_hooks._HERMES_REQUIRED_HOOKS
                        ]
                    }
                ),
                encoding="utf-8",
            )
            state_dir = self.data / "hooks"
            state_dir.mkdir(exist_ok=True)
            (state_dir / "hermes-direct-native-state.json").write_text(
                json.dumps(
                    {
                        "schema_version": 1,
                        "connector": "hermes",
                        "status": "pending_reload",
                        "command": command,
                        "reload_required": True,
                        "running_host_verified": False,
                    }
                ),
                encoding="utf-8",
            )
        elif connector == "claudecode":
            path = self.profile / ".claude" / "settings.json"
            path.parent.mkdir(exist_ok=True)
            command_parts = _split_windows(command)
            command_basename = Path(command_parts[0]).name.casefold() if command_parts else ""
            exec_form = command_basename in {
                "defenseclaw-hook.exe",
                "defenseclaw-hook.cmd",
                "defenseclaw-hook.bat",
                "powershell",
                "powershell.exe",
                "pwsh",
                "pwsh.exe",
            }
            handler_command = command_parts[0] if exec_form else command
            handler_args = command_parts[1:] if exec_form else []
            if exec_form and command_basename.startswith("defenseclaw-hook") and not handler_args:
                handler_args = ["hook", "--connector", "claudecode"]
            events: dict[str, object] = {}
            for event in doctor_hooks._CLAUDE_CONTRACT_EVENTS[claude_contract]:
                matcher, timeout = _CLAUDE_REQUIRED_HOOKS[event]
                handler: dict[str, object] = {
                    "type": "command",
                    "command": handler_command,
                    "timeout": timeout,
                }
                if exec_form:
                    handler["args"] = handler_args
                if event == "MessageDisplay":
                    handler["async"] = True
                entry: dict[str, object] = {"hooks": [handler]}
                if matcher is not None:
                    entry["matcher"] = matcher
                events[event] = [entry]
            if extra_command:
                assert isinstance(events["PostToolUse"], list)
                events["PostToolUse"].append({"hooks": [{"type": "command", "command": extra_command, "timeout": 30}]})
            path.write_text(json.dumps({"hooks": events}), encoding="utf-8")
        else:
            raise ValueError(f"unsupported test connector: {connector}")
        self._lock(
            connector,
            path,
            contract=(
                codex_contract
                if connector == "codex"
                else claude_contract if connector == "claudecode" else None
            ),
            version="v6",
        )
        return path

    def _antigravity_config(self, runtime: Path, *, legacy: bool = False) -> Path:
        document: dict[str, object] = {}
        for event in ("PreInvocation", "PreToolUse", "PostToolUse", "PostInvocation", "Stop"):
            handler = {
                "type": "command",
                "command": self._encoded_hook_command(runtime, "antigravity", event=event, legacy=legacy),
                "timeout": 30,
            }
            entries: list[object]
            if event in {"PreToolUse", "PostToolUse"}:
                entries = [{"matcher": "*", "hooks": [handler]}]
            else:
                entries = [handler]
            document[f"defenseclaw-antigravity-{event.lower()}"] = {event: entries}
        config = self.profile / ".gemini" / "config" / "hooks.json"
        config.parent.mkdir(parents=True, exist_ok=True)
        config.write_text(json.dumps(document), encoding="utf-8")
        self._lock("antigravity", config, version="v8")
        return config

    def _fail_mode_drift(self, connector: str) -> list[str]:
        from defenseclaw import fail_mode

        cfg = SimpleNamespace(
            data_dir=str(self.data), claw=SimpleNamespace(workspace_dir=""), deployment_mode="single_user"
        )
        with (
            patch.object(fail_mode, "_is_windows", return_value=True),
            patch.object(fail_mode, "registration_unguarded", return_value=False),
            patch.object(cmd_doctor, "_packaged_windows_install_root", return_value=str(self.install)),
            patch("defenseclaw.inventory.agent_discovery._windows_acl_write_error", return_value=None),
            patch.dict(os.environ, {"PATH": str(self.install), "PATHEXT": ".EXE;.CMD"}),
        ):
            return fail_mode.registration_integrity_drift(cfg, connector)

    def test_windows_antigravity_and_hermes_fail_mode_run_the_doctor_validator(self) -> None:
        # guardrail fail-mode checks the Windows Antigravity and Hermes
        # registration with the doctor's validator (rel-1-0-4 GAP-0600). A
        # Hermes host that has not reloaded yet runs DefenseClaw's current
        # file, so pending-reload is not drift.
        runtime = self._runtime()
        lane = self.root / "lane" / "defenseclaw-hook.exe"
        lane.parent.mkdir()
        lane.write_bytes(b"MZold-copy")
        command = f'"{runtime}" hook --connector hermes'
        cases = {
            "antigravity pristine": (lambda: self._antigravity_config(runtime), []),
            "antigravity old launcher": (
                lambda: self._antigravity_config(runtime, legacy=True),
                ["hook-runtime-stale"],
            ),
            "antigravity repointed": (lambda: self._antigravity_config(lane), ["registration-foreign"]),
            "hermes pending reload": (lambda: self._config("hermes", command), []),
            "hermes old launcher": (
                lambda: self._config("hermes", f"& '{runtime}' hook --connector hermes"),
                ["hook-runtime-stale"],
            ),
            "hermes repointed": (
                lambda: self._config("hermes", f'"{lane}" hook --connector hermes'),
                ["registration-foreign"],
            ),
        }
        for label, (install, drift) in cases.items():
            with self.subTest(label):
                install()
                connector = label.split()[0]
                self.assertEqual(self._fail_mode_drift(connector), drift)

    def test_hermes_direct_native_registration_is_pending_reload(self) -> None:
        runtime = self._runtime()
        command = f'"{runtime}" hook --connector hermes'
        config = self._config("hermes", command)

        check = self._validate("hermes", config)

        self.assertFalse(check.healthy, check.detail)
        self.assertEqual(check.state, "pending-reload")
        self.assertIn("hook_entries=23", check.detail)
        self.assertIn("allowlist_entries=23", check.detail)
        self.assertIn("Windows-native executable", check.detail)
        self.assertIn("live=false", check.detail)
        self.assertIn("cannot verify which hooks an already running host loaded", check.detail)
        self.assertNotIn("must be reloaded or restarted", check.detail)
        self.assertIn("close every Hermes CLI/TUI/gateway/desktop/service host", check.repair)
        self.assertIn("run 'defenseclaw doctor'", check.repair)
        self.assertIn("start Hermes again after the on-disk checks pass", check.repair)

    def test_hermes_direct_command_matches_upstream_shlex_argv(self) -> None:
        command = (
            '"C:/Users/Kevin O\'Brien/Defense Claw $Preview/defenseclaw-hook.exe" '
            "hook --connector hermes"
        )

        self.assertEqual(
            shlex.split(command),
            [
                "C:/Users/Kevin O'Brien/Defense Claw $Preview/defenseclaw-hook.exe",
                "hook",
                "--connector",
                "hermes",
            ],
        )

    def test_hermes_rejects_shell_wrapper_and_missing_exact_allowlist_pair(self) -> None:
        runtime = self._runtime()
        command = f"& '{runtime}' hook --connector hermes"
        config = self._config("hermes", command)

        wrapped = self._validate("hermes", config)
        self.assertFalse(wrapped.healthy)
        self.assertIn("directly quoted native", wrapped.detail)

        command = f'"{runtime}" hook --connector hermes'
        config = self._config("hermes", command)
        allowlist = config.parent / "shell-hooks-allowlist.json"
        document = json.loads(allowlist.read_text(encoding="utf-8"))
        document["approvals"] = document["approvals"][1:]
        allowlist.write_text(json.dumps(document), encoding="utf-8")
        stale = self._validate("hermes", config)
        self.assertFalse(stale.healthy)
        self.assertIn("missing exact DefenseClaw approvals", stale.detail)

    def test_hermes_rejects_unexpected_and_inconsistent_owned_allowlist_pairs(self) -> None:
        runtime = self._runtime()
        command = f'"{runtime}" hook --connector hermes'
        config = self._config("hermes", command)
        allowlist = config.parent / "shell-hooks-allowlist.json"
        document = json.loads(allowlist.read_text(encoding="utf-8"))
        document["approvals"].append({"event": "future_event", "command": command})
        allowlist.write_text(json.dumps(document), encoding="utf-8")

        unexpected = self._validate("hermes", config)
        self.assertFalse(unexpected.healthy)
        self.assertIn("unexpected Hermes event future_event", unexpected.detail)

        config = self._config("hermes", command)
        document = json.loads(allowlist.read_text(encoding="utf-8"))
        document["approvals"].append(
            {
                "event": next(iter(doctor_hooks._HERMES_REQUIRED_HOOKS)),
                "command": '"C:\\Other\\defenseclaw-hook.exe" hook --connector hermes',
            }
        )
        allowlist.write_text(json.dumps(document), encoding="utf-8")

        inconsistent = self._validate("hermes", config)
        self.assertFalse(inconsistent.healthy)
        self.assertIn("inconsistent DefenseClaw approval", inconsistent.detail)

    def test_hermes_ignores_a_foreign_powershell_allowlist_approval(self) -> None:
        # GAP-1304: a user's own `pwsh -NoProfile -File x.ps1` approval made
        # every Hermes setup fail with "unsupported launcher arguments".
        runtime = self._runtime()
        command = f'"{runtime}" hook --connector hermes'
        config = self._config("hermes", command)
        allowlist = config.parent / "shell-hooks-allowlist.json"
        document = json.loads(allowlist.read_text(encoding="utf-8"))
        document["approvals"].append(
            {
                "event": next(iter(doctor_hooks._HERMES_REQUIRED_HOOKS)),
                "command": "pwsh -NoProfile -File C:/Users/u/hooks/own-hook.ps1",
            }
        )
        allowlist.write_text(json.dumps(document), encoding="utf-8")

        result = self._validate("hermes", config)
        self.assertNotIn("launcher arguments", result.detail)
        self.assertIn("registration is valid", result.detail)

    def _validate(
        self,
        connector: str,
        config: Path,
        *,
        search_path: str = "",
        pathext: str = ".EXE;.CMD",
        managed_settings_paths: tuple[str, ...] | None = (),
        inspect_effective_policy: bool = True,
        workspace_dir: str = "",
        cli_settings: str | None = None,
        remote_settings_path: str | None = None,
        managed_enterprise: bool = False,
        codex_per_user: bool = False,
    ):
        return validate_windows_hook_registration(
            connector=connector,
            config_path=str(config),
            data_dir=str(self.data),
            install_root=str(self.install),
            search_path=search_path,
            pathext=pathext,
            claude_managed_settings_paths=managed_settings_paths,
            inspect_effective_policy=inspect_effective_policy,
            workspace_dir=workspace_dir,
            claude_cli_settings=cli_settings,
            claude_remote_settings_path=remote_settings_path,
            managed_enterprise=managed_enterprise,
            codex_per_user=codex_per_user,
        )

    def _contract_check(self, connector: str, config: Path) -> tuple[_DoctorResult, str]:
        obsolete = [
            str(self.data / "hooks" / "inspect-tool.sh"),
            str(self.data / "hooks" / ("codex-hook.sh" if connector == "codex" else "claude-code-hook.sh")),
        ]
        self._lock(connector, config, runtime_paths=obsolete)
        result = _DoctorResult()
        output = io.StringIO()
        previous = cmd_doctor._json_mode
        cmd_doctor._json_mode = False
        try:
            with (
                contextlib.redirect_stdout(output),
                patch("defenseclaw.inventory.agent_discovery._windows_acl_write_error", return_value=None),
                patch(
                    "defenseclaw.doctor_hooks._windows_known_folder_path",
                    return_value=str(self.root / "Trusted Program Files"),
                ),
                patch("defenseclaw.commands.cmd_doctor.subprocess.run") as run_mock,
            ):
                _check_hook_contract_lock(
                    self.cfg,
                    connector,
                    result,
                    platform_name="nt",
                    config_path=str(config),
                    install_root=str(self.install),
                    search_path=str(self.install),
                    pathext=".EXE;.CMD;.PS1",
                )
            run_mock.assert_not_called()
        finally:
            cmd_doctor._json_mode = previous
        return result, output.getvalue()

    def test_healthy_quoted_executable_path_with_spaces_for_claude(self) -> None:
        runtime = self._runtime()
        config = self._config("claudecode", f'"{runtime}" hook --connector claudecode')
        check = self._validate("claudecode", config)
        self.assertEqual(check.state, "healthy", check.detail)
        self.assertIn("Windows-native executable", check.detail)
        self.assertIn("entries=28", check.detail)

    def test_healthy_devin_matrix_reports_exact_limitations(self) -> None:
        config, runtime = self._devin_config(foreign=True)

        check = self._validate("devin", config)

        self.assertEqual(check.state, "healthy", check.detail)
        self.assertEqual(os.path.normcase(check.target), os.path.normcase(str(runtime)))
        self.assertIn("Windows-native executable", check.detail)
        self.assertIn("entries=8", check.detail)
        self.assertIn("exit 2 blocks supported pre/control events", check.detail)
        self.assertIn("other hook errors fail open", check.detail)
        self.assertIn("Restricted Mode disables hooks and agents", check.detail)
        self.assertIn("native OTLP, proxy, ACP, cloud, and plugins are unclaimed", check.detail)

    def test_devin_services_uses_native_semantic_validator_on_windows(self) -> None:
        config, runtime = self._devin_config()
        result = _DoctorResult(passive=True, quiet=True)

        _check_devin_hooks(
            self.cfg,
            result,
            platform_name="nt",
            config_path=str(config),
            install_root=str(self.install),
            search_path=str(runtime.parent),
            pathext=".EXE",
        )

        rows = [row for row in result.checks if row["label"] == "Devin hooks"]
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["status"], "pass", rows[0]["detail"])
        self.assertIn("healthy Windows-native executable registration", rows[0]["detail"])

    def test_devin_legacy_direct_bash_command_parses_literal_shell_metacharacters(self) -> None:
        target = r"C:/Users/Kevin O'Brien/Defense Claw $Preview/defenseclaw-hook.exe"
        command = r"'C:/Users/Kevin O'\''Brien/Defense Claw $Preview/defenseclaw-hook.exe' hook --connector devin"

        parsed, args, kind = doctor_hooks._command_target(command, "devin")

        self.assertEqual(parsed, target)
        self.assertEqual(args, ["hook", "--connector", "devin"])
        self.assertEqual(kind, "direct")

    def test_devin_current_encoded_command_parses_awaited_gui_runtime(self) -> None:
        runtime = self._runtime()
        command = self._encoded_hook_command(runtime, "devin")

        parsed, args, kind = doctor_hooks._command_target(command, "devin")

        self.assertEqual(os.path.normcase(parsed), os.path.normcase(str(runtime)))
        self.assertEqual(args, ["hook", "--connector", "devin"])
        self.assertEqual(kind, "direct")

    def test_devin_rejects_duplicate_handler_and_incomplete_matrix(self) -> None:
        for mutation, expected in (
            (
                lambda document: document["hooks"]["PreToolUse"][0]["hooks"].append(
                    dict(document["hooks"]["PreToolUse"][0]["hooks"][0])
                ),
                "has 2 DefenseClaw handlers",
            ),
            (
                lambda document: document["hooks"].pop("SessionEnd"),
                "missing SessionEnd",
            ),
        ):
            with self.subTest(expected=expected):
                config, _runtime = self._devin_config()
                document = json.loads(config.read_text(encoding="utf-8"))
                mutation(document)
                config.write_text(json.dumps(document), encoding="utf-8")

                check = self._validate("devin", config)

                self.assertEqual(check.state, "stale", check.detail)
                self.assertIn(expected, check.detail)
                self.assertIn("setup devin --yes --restart", check.detail)

    def test_native_stable_hook_runtime_is_accepted_for_codex_and_claude(self) -> None:
        local_app_data = self.root / "Local AppData"
        runtime = local_app_data / "DefenseClaw" / "HookRuntime" / "defenseclaw-hook.exe"
        runtime.parent.mkdir(parents=True)
        runtime.write_bytes(b"MZfixture")

        with (
            patch(
                "defenseclaw.doctor_hooks._windows_known_folder_path",
                return_value=str(local_app_data),
            ),
            patch("defenseclaw.inventory.agent_discovery._windows_acl_write_error", return_value=None),
        ):
            for connector in ("codex", "claudecode"):
                with self.subTest(connector=connector):
                    config = self._config(connector, f'"{runtime}" hook --connector {connector}')
                    check = self._validate(connector, config)
                    self.assertEqual(check.state, "healthy", check.detail)
                    self.assertEqual(os.path.normcase(check.target), os.path.normcase(str(runtime)))

    def test_healthy_claude_exec_form_with_path_spaces(self) -> None:
        runtime = self._runtime()
        config = self._config("claudecode", str(runtime))
        document = json.loads(config.read_text(encoding="utf-8"))
        for entries in document["hooks"].values():
            entries[0]["hooks"][0]["args"] = ["hook", "--connector", "claudecode"]
        config.write_text(json.dumps(document), encoding="utf-8")

        check = self._validate("claudecode", config)
        self.assertEqual(check.state, "healthy", check.detail)
        self.assertEqual(os.path.normcase(check.target), os.path.normcase(str(runtime)))

    def test_claude_launcher_guard_form_is_healthy_and_edits_are_not(self) -> None:
        # GAP-1091: per-user Setup runs the launcher through cmd.exe so a
        # missing launcher blocks; doctor must read it as the exec form it runs.
        runtime = self._runtime()
        processor = ntpath.join(os.environ.get("SystemRoot") or "C:\\Windows", "System32", "cmd.exe")
        guard = [
            "/d", "/c", "if", "exist", str(runtime), "(", str(runtime), "hook", "--connector", "claudecode", ")",
            "else", "(", "echo", *CLAUDE_LAUNCHER_GUARD_WORDS, "1>&2", "&", "exit", "/b", "2", ")",
        ]
        config = self._config("claudecode", str(runtime))
        document = json.loads(config.read_text(encoding="utf-8"))
        for entries in document["hooks"].values():
            entries[0]["hooks"][0]["command"] = processor
            entries[0]["hooks"][0]["args"] = guard
        config.write_text(json.dumps(document), encoding="utf-8")
        check = self._validate("claudecode", config)
        self.assertEqual(check.state, "healthy", check.detail)
        self.assertEqual(os.path.normcase(check.target), os.path.normcase(str(runtime)))

        for entries in document["hooks"].values():
            entries[0]["hooks"][0]["args"] = [*guard[:-2], "0", ")"]
        config.write_text(json.dumps(document), encoding="utf-8")
        self.assertNotEqual(self._validate("claudecode", config).state, "healthy")

    def test_claude_pretool_guard_form_is_healthy_and_edits_are_not(self) -> None:
        # Per-user Setup's PreToolUse handler runs the installed full hook as
        # the launcher guard (cmd.exe broke Cursor's import, GAP-1011); doctor
        # must read it as the exec form it runs.
        runtime = self._runtime()
        installed = self.install / "bin" / "defenseclaw-hook.exe"
        installed.parent.mkdir(parents=True, exist_ok=True)
        installed.write_bytes(b"MZfixture")
        config = self._config("claudecode", str(runtime))
        document = json.loads(config.read_text(encoding="utf-8"))
        guard_args = ["launcher-guard", str(runtime), "hook", "--connector", "claudecode"]
        for entries in document["hooks"].values():
            entries[0]["hooks"][0]["args"] = ["hook", "--connector", "claudecode"]
        document["hooks"]["PreToolUse"][0]["hooks"][0]["command"] = str(installed)
        document["hooks"]["PreToolUse"][0]["hooks"][0]["args"] = guard_args
        config.write_text(json.dumps(document), encoding="utf-8")
        check = self._validate("claudecode", config)
        self.assertEqual(check.state, "healthy", check.detail)
        self.assertEqual(os.path.normcase(check.target), os.path.normcase(str(runtime)))

        document["hooks"]["PreToolUse"][0]["hooks"][0]["args"] = [*guard_args, "--fail-open"]
        config.write_text(json.dumps(document), encoding="utf-8")
        self.assertNotEqual(self._validate("claudecode", config).state, "healthy")

    def test_claude_exec_form_rejects_malformed_args(self) -> None:
        runtime = self._runtime()
        config = self._config("claudecode", str(runtime))
        document = json.loads(config.read_text(encoding="utf-8"))
        for entries in document["hooks"].values():
            entries[0]["hooks"][0]["args"] = "hook --connector claudecode"
        config.write_text(json.dumps(document), encoding="utf-8")

        check = self._validate("claudecode", config)
        self.assertEqual(check.state, "malformed", check.detail)

    def test_codex_bare_executable_uses_safe_pathext_order(self) -> None:
        self._runtime("defenseclaw-hook.cmd")
        exe = self._runtime()
        command = "set NoDefaultCurrentDirectoryInExePath=1&& defenseclaw-hook hook --connector codex"
        config = self._config("codex", command)
        check = self._validate(
            "codex",
            config,
            search_path=str(self.install),
            pathext=".EXE;.CMD;.PS1",
        )
        self.assertEqual(check.state, "healthy", check.detail)
        self.assertEqual(os.path.normcase(check.target), os.path.normcase(str(exe)))

    def test_codex_native_hash_matches_vendor_canonical_identity(self) -> None:
        self.assertEqual(
            _codex_command_hook_hash(
                "pre_tool_use",
                "*",
                {
                    "type": "command",
                    "command": "generic-command",
                    "command_windows": "windows-command",
                    "timeout": 30,
                    "async": False,
                    "statusMessage": "Checking DefenseClaw policy",
                },
            ),
            "sha256:00d233bf308896ec04f67e2fee61ac2962df3c0afbe80c9d8bc6975ec3697786",
        )

    def test_codex_native_hash_matches_go_encoder_for_line_separators(self) -> None:
        handler = {
            "type": "command",
            "command": "generic-command",
            "command_windows": "C:\\Tools\\line\u2028paragraph\u2029\\defenseclaw-hook.exe",
            "timeout": 30,
            "async": False,
            "statusMessage": "Checking\u2028DefenseClaw\u2029policy",
        }
        expected = "sha256:1534d4ba6c374c49c19398a340d64feee0a2d9639d7f2d42e03c6b1573623aac"

        # Cross-language fixture from Go's codexCommandHookHashForPlatform,
        # whose encoding/json serializer escapes U+2028 and U+2029.
        self.assertEqual(
            _codex_command_hook_hash("pre_tool_use", "PowerShell\u2028Command\u2029", handler),
            expected,
        )
        self.assertEqual(
            _codex_trusted_hash("pre_tool_use", "PowerShell\u2028Command\u2029", handler),
            expected,
        )

    def test_codex_current_contract_requires_exact_native_trust_matrix(self) -> None:
        runtime = self._runtime()
        command = f'"{runtime}" hook --connector codex'
        config = self._config("codex", command, codex_contract="codex-hooks-v4")
        document = tomllib.loads(config.read_text(encoding="utf-8"))
        state = document["hooks"]["state"]

        check = self._validate("codex", config)
        self.assertEqual(check.state, "healthy", check.detail)

        tampered = config.read_text(encoding="utf-8").replace(
            next(iter(state.values()))["trusted_hash"],
            "sha256:" + "0" * 64,
            1,
        )
        config.write_text(tampered, encoding="utf-8")
        check = self._validate("codex", config)
        self.assertEqual(check.state, "stale", check.detail)
        self.assertIn("not trusted", check.detail)

    def test_codex_generic_contract_uses_trusted_ten_event_matrix(self) -> None:
        runtime = self._runtime()
        config = self._config(
            "codex",
            f'"{runtime}" hook --connector codex',
            codex_contract="codex-hooks-v3-generic",
        )
        document = tomllib.loads(config.read_text(encoding="utf-8"))

        self.assertIn("SubagentStart", document["hooks"])
        self.assertNotIn("SessionEnd", document["hooks"])
        check = self._validate("codex", config)
        self.assertEqual(check.state, "healthy", check.detail)

    def test_codex_obsolete_gateway_precedes_current_contract_trust_mismatch(self) -> None:
        runtime = self._runtime()
        command = f'"{runtime}" hook --connector codex'
        config = self._config("codex", command)
        self._lock("codex", config, contract="codex-hooks-v3")

        obsolete = self._runtime("defenseclaw-gateway.exe")
        config.write_text(
            config.read_text(encoding="utf-8").replace(
                str(runtime).replace("\\", "\\\\"), str(obsolete).replace("\\", "\\\\")
            ),
            encoding="utf-8",
        )

        check = self._validate("codex", config)
        self.assertEqual(check.state, "stale", check.detail)
        self.assertIn("obsolete gateway launcher", check.detail)
        self.assertIn("defenseclaw setup codex --yes --restart", check.detail)

    def test_codex_post_install_policy_change_and_inspection_failure_are_blocking(self) -> None:
        runtime = self._runtime()
        config = self._config("codex", f'"{runtime}" hook --connector codex')
        original = config.read_bytes()

        healthy = self._validate("codex", config)
        self.assertEqual(healthy.state, "healthy", healthy.detail)

        with patch(
            "defenseclaw.doctor_hooks._codex_effective_policy_inspector",
            return_value=(True, "changed cloud requirements"),
        ):
            blocked = self._validate("codex", config)
        self.assertEqual(blocked.state, "policy-blocked", blocked.detail)
        self.assertIn("allow_managed_hooks_only=true", blocked.detail)
        self.assertIn("changed cloud requirements", blocked.detail)

        with patch(
            "defenseclaw.doctor_hooks._codex_effective_policy_inspector",
            side_effect=OSError("app-server unavailable"),
        ):
            unavailable = self._validate("codex", config)
        self.assertEqual(unavailable.state, "policy-blocked", unavailable.detail)
        self.assertIn("cannot inspect effective Codex policy", unavailable.detail)
        self.assertEqual(config.read_bytes(), original)

    def test_passive_codex_registration_check_never_starts_policy_inspector(self) -> None:
        runtime = self._runtime()
        config = self._config("codex", f'"{runtime}" hook --connector codex')
        self.policy_inspector_mock.reset_mock()

        check = self._validate("codex", config, inspect_effective_policy=False)

        self.assertTrue(check.healthy, check.detail)
        self.policy_inspector_mock.assert_not_called()

    def test_codex_effective_policy_inspector_uses_bounded_app_server_rpc(self) -> None:
        class RecordingBytesIO(io.BytesIO):
            recorded = b""
            bytes_read = 0

            def read(self, size: int = -1) -> bytes:
                value = super().read(size)
                self.bytes_read += len(value)
                return value

            def close(self) -> None:
                self.recorded = self.getvalue()
                super().close()

        stdin = RecordingBytesIO()
        stdout = io.BytesIO(
            b'{"id":1,"result":{"codexHome":"C:\\\\Users\\\\test\\\\.codex"}}\n'
            b'{"id":2,"result":{"requirements":{"allowManagedHooksOnly":true}}}\n'
        )
        stderr = RecordingBytesIO(b"x" * (96 * 1024))
        process = SimpleNamespace(
            pid=1234,
            stdin=stdin,
            stdout=stdout,
            stderr=stderr,
            poll=MagicMock(return_value=0),
            wait=MagicMock(return_value=0),
            terminate=MagicMock(),
            kill=MagicMock(),
        )
        job = MagicMock()
        job.terminate_sync.return_value = True
        executable = str(self.install / "codex.exe")
        config = self.profile / ".codex" / "config.toml"
        with (
            patch("defenseclaw.doctor_hooks._codex_policy_executable", return_value=executable),
            patch("defenseclaw.doctor_hooks.subprocess.Popen", return_value=process) as popen,
            patch("defenseclaw.tui.windows_process.WindowsJob", return_value=job) as job_type,
        ):
            managed_only, source = _inspect_codex_effective_hook_policy(str(self.data), str(config))

        self.assertTrue(managed_only)
        self.assertIn(executable, source)
        messages = [json.loads(line) for line in stdin.recorded.splitlines()]
        self.assertEqual(
            [message.get("method") for message in messages],
            [
                "initialize",
                "initialized",
                "configRequirements/read",
            ],
        )
        popen.assert_called_once()
        argv = popen.call_args.args[0]
        self.assertEqual(argv, [executable, "app-server", "--stdio"])
        self.assertFalse(popen.call_args.kwargs["shell"])
        self.assertEqual(popen.call_args.kwargs["env"]["CODEX_HOME"], str(config.parent))
        creationflags = popen.call_args.kwargs["creationflags"]
        if os.name == "nt":
            self.assertTrue(creationflags & getattr(subprocess, "CREATE_NO_WINDOW", 0))
            self.assertTrue(creationflags & getattr(subprocess, "CREATE_SUSPENDED", 0x00000004))
        else:
            self.assertEqual(creationflags, 0)
        process.terminate.assert_not_called()
        process.kill.assert_not_called()
        if os.name == "nt":
            job_type.assert_called_once_with(1234, allow_breakaway=False)
            job.terminate_sync.assert_called_once_with(timeout=2)
            job.close.assert_called_once()
        else:
            job_type.assert_not_called()
            job.terminate_sync.assert_not_called()
            job.close.assert_not_called()
        self.assertEqual(stderr.bytes_read, 96 * 1024)

    @unittest.skipUnless(os.name == "nt", "Windows Job Object cleanup contract")
    def test_codex_policy_cleanup_closes_nonempty_job_before_descendant_held_pipes(self) -> None:
        job_closed = threading.Event()

        class JobHeldStdout:
            def __init__(self) -> None:
                self.responses = iter(
                    (
                        b'{"id":1,"result":{}}\n',
                        b'{"id":2,"result":{"requirements":null}}\n',
                    )
                )
                self.closed = False

            def readline(self, _limit: int) -> bytes:
                try:
                    return next(self.responses)
                except StopIteration:
                    job_closed.wait(5)
                    return b""

            def close(self) -> None:
                if not job_closed.is_set():
                    raise AssertionError("stdout closed before kill-on-close Job handle")
                self.closed = True

        class JobHeldStderr:
            def __init__(self) -> None:
                self.closed = False

            def read(self, _size: int) -> bytes:
                job_closed.wait(5)
                return b""

            def close(self) -> None:
                if not job_closed.is_set():
                    raise AssertionError("stderr closed before kill-on-close Job handle")
                self.closed = True

        stdin = io.BytesIO()
        stdout = JobHeldStdout()
        stderr = JobHeldStderr()
        process = SimpleNamespace(
            pid=1234,
            stdin=stdin,
            stdout=stdout,
            stderr=stderr,
            poll=MagicMock(return_value=0),
            wait=MagicMock(return_value=0),
            terminate=MagicMock(),
            kill=MagicMock(),
        )
        job = MagicMock()
        job.terminate_sync.return_value = False
        job.close.side_effect = job_closed.set
        executable = str(self.install / "codex.exe")
        config = self.profile / ".codex" / "config.toml"

        with (
            patch("defenseclaw.doctor_hooks._codex_policy_executable", return_value=executable),
            patch("defenseclaw.doctor_hooks.subprocess.Popen", return_value=process),
            patch("defenseclaw.tui.windows_process.WindowsJob", return_value=job),
            self.assertRaises(_InspectionError) as raised,
        ):
            _inspect_codex_effective_hook_policy(str(self.data), str(config))

        self.assertIn("Job Object did not become empty", raised.exception.detail)
        job.close.assert_called_once()
        self.assertTrue(stdout.closed)
        self.assertTrue(stderr.closed)

    @unittest.skipUnless(os.name == "nt", "Windows Job Object cleanup contract")
    def test_codex_policy_cleanup_preserves_primary_rpc_error(self) -> None:
        process = SimpleNamespace(
            pid=1234,
            stdin=io.BytesIO(),
            stdout=io.BytesIO(b'{"id":1,"result":{}}\n{"id":2,"error":{"code":-32000,"message":"primary failure"}}\n'),
            stderr=io.BytesIO(),
            poll=MagicMock(return_value=0),
            wait=MagicMock(return_value=0),
            terminate=MagicMock(),
            kill=MagicMock(),
        )
        job = MagicMock()
        job.terminate_sync.side_effect = OSError("secondary cleanup failure")
        executable = str(self.install / "codex.exe")
        config = self.profile / ".codex" / "config.toml"

        with (
            patch("defenseclaw.doctor_hooks._codex_policy_executable", return_value=executable),
            patch("defenseclaw.doctor_hooks.subprocess.Popen", return_value=process),
            patch("defenseclaw.tui.windows_process.WindowsJob", return_value=job),
            self.assertRaises(_InspectionError) as raised,
        ):
            _inspect_codex_effective_hook_policy(str(self.data), str(config))

        self.assertIn("Codex policy RPC 2 failed", raised.exception.detail)
        self.assertIn("primary failure", raised.exception.detail)
        self.assertNotIn("secondary cleanup failure", raised.exception.detail)
        job.close.assert_called_once()

    def test_codex_policy_executable_admits_exact_setup_selected_lock_evidence(self) -> None:
        executable = self.install / "codex.exe"
        executable.write_bytes(b"MZnative-codex")
        digest = hashlib.sha256(executable.read_bytes()).hexdigest()
        lock = {
            "version": 2,
            "connectors": {
                "codex": {
                    "contract_id": "codex-hooks-v3-generic",
                    "compatibility_status": "known",
                    "raw_agent_version": "codex-cli 0.144.3",
                    "normalized_agent_version": "0.144.3",
                    "agent_executable": str(executable),
                    "agent_executable_source": "setup-selected",
                    "agent_executable_sha256": digest,
                }
            },
        }
        (self.data / "hook_contract_lock.json").write_text(json.dumps(lock), encoding="utf-8")
        with (
            patch("defenseclaw.inventory.agent_discovery._windows_acl_write_error", return_value=None),
            patch("defenseclaw.agent_selection.is_setup_trusted_binary", return_value=True),
            patch("defenseclaw.agent_selection.stable_executable_sha256", return_value=digest),
        ):
            selected = _codex_policy_executable(str(self.data))

        self.assertEqual(os.path.normcase(selected), os.path.normcase(str(executable)))

    def test_codex_policy_executable_rejects_command_processor_wrapper(self) -> None:
        executable = self.install / "codex.cmd"
        executable.write_text("@echo off\r\n", encoding="utf-8")
        digest = hashlib.sha256(executable.read_bytes()).hexdigest()
        lock = {
            "version": 2,
            "connectors": {
                "codex": {
                    "contract_id": "codex-hooks-v3-generic",
                    "compatibility_status": "known",
                    "raw_agent_version": "codex-cli 0.144.3",
                    "normalized_agent_version": "0.144.3",
                    "agent_executable": str(executable),
                    "agent_executable_source": "setup-selected",
                    "agent_executable_sha256": digest,
                }
            },
        }
        (self.data / "hook_contract_lock.json").write_text(json.dumps(lock), encoding="utf-8")

        with self.assertRaises(_InspectionError) as raised:
            _codex_policy_executable(str(self.data))

        self.assertEqual(raised.exception.state, "policy-blocked")
        self.assertIn("native Windows .exe", raised.exception.detail)

    def test_codex_executable_changed_after_setup_names_the_setup_rerun(self) -> None:
        """GAP-0129: after a Codex update the evidence mismatch says to re-run
        setup, and the Codex hooks row (like Hook contract, from the same
        check) carries it as its Next step."""
        executable = self.install / "codex.exe"
        executable.write_bytes(b"MZnative-codex")
        lock = {
            "version": 2,
            "connectors": {
                "codex": {
                    "contract_id": "codex-hooks-v3-generic",
                    "compatibility_status": "known",
                    "raw_agent_version": "codex-cli 0.144.3",
                    "normalized_agent_version": "0.144.3",
                    "agent_executable": str(executable),
                    "agent_executable_source": "setup-selected",
                    "agent_executable_sha256": "0" * 64,
                }
            },
        }
        (self.data / "hook_contract_lock.json").write_text(json.dumps(lock), encoding="utf-8")
        with (
            patch("defenseclaw.inventory.agent_discovery._windows_acl_write_error", return_value=None),
            patch("defenseclaw.agent_selection.is_setup_trusted_binary", return_value=True),
            patch("defenseclaw.agent_selection.stable_executable_sha256", return_value="1" * 64),
            self.assertRaises(_InspectionError) as raised,
        ):
            _inspect_codex_effective_hook_policy(str(self.data), str(self.data / "config.toml"))
        self.assertIn("no longer matches protected Setup evidence", raised.exception.detail)
        self.assertIn("defenseclaw setup codex --yes", raised.exception.repair)

        check = WindowsHookCheck("policy-blocked", raised.exception.detail, repair=raised.exception.repair)
        result = _DoctorResult()
        with patch.object(cmd_doctor, "_windows_native_hook_check", return_value=check):
            _check_codex_hooks(self.cfg, result, platform_name="nt", config_path=str(self.data / "config.toml"))
        self.assertEqual(result.checks[-1]["status"], "fail")
        self.assertIn("defenseclaw setup codex --yes", result.checks[-1]["remediation"])

    def test_codex_policy_executable_never_uses_automatic_discovery_cache(self) -> None:
        (self.data / "agent_discovery.json").write_text(
            json.dumps({"agents": {"codex": {"binary_path": str(self.install / "codex.cmd")}}}),
            encoding="utf-8",
        )
        with self.assertRaises(_InspectionError) as raised:
            _codex_policy_executable(str(self.data))

        self.assertEqual(raised.exception.state, "policy-blocked")
        self.assertIn("protected Codex executable evidence", raised.exception.detail)

    def test_codex_registration_ignores_stale_discovery_wrapper_after_protected_policy_check(self) -> None:
        runtime = self._runtime()
        config = self._config("codex", f'"{runtime}" hook --connector codex')
        wrapper = self.root / "node" / "codex.CMD"
        wrapper.parent.mkdir()
        wrapper.write_text("@echo off\r\n", encoding="utf-8")
        (self.data / "agent_discovery.json").write_text(
            json.dumps({"agents": {"codex": {"installed": True, "binary_path": str(wrapper)}}}),
            encoding="utf-8",
        )

        check = self._validate("codex", config)

        self.assertEqual(check.state, "healthy", check.detail)
        self.assertIn("policy=test effective requirements", check.detail)
        self.policy_inspector_mock.assert_called_once_with(str(self.data), str(config))

    def test_codex_contract_lock_cannot_downgrade_a_current_agent(self) -> None:
        runtime = self._runtime()
        config = self._config("codex", f'"{runtime}" hook --connector codex')
        lock_path = self.data / "hook_contract_lock.json"
        lock = json.loads(lock_path.read_text(encoding="utf-8"))
        lock["connectors"]["codex"]["normalized_agent_version"] = "0.144.3"
        lock_path.write_text(json.dumps(lock), encoding="utf-8")

        check = self._validate("codex", config)

        self.assertEqual(check.state, "stale", check.detail)
        self.assertIn("does not match the recorded agent version", check.detail)

    def test_codex_requires_complete_exact_installed_hook_matrix(self) -> None:
        runtime = self._runtime()
        command = f'"{runtime}" hook --connector codex'
        mutations = {
            "missing-event": lambda document: document["hooks"].pop("PermissionRequest"),
            "narrow-matcher": lambda document: document["hooks"]["PreToolUse"][0].update({"matcher": "Bash"}),
            "async-enforcement": lambda document: document["hooks"]["PreToolUse"][0]["hooks"][0].update(
                {"async": True}
            ),
            "wrong-timeout": lambda document: document["hooks"]["Stop"][0]["hooks"][0].update({"timeout": 30}),
            "split-native-identity": lambda document: document["hooks"]["PreToolUse"][0]["hooks"][0].update(
                {"command_windows": command + " --different"}
            ),
            "duplicate-owned-handler": lambda document: document["hooks"]["PreToolUse"][0]["hooks"].append(
                dict(document["hooks"]["PreToolUse"][0]["hooks"][0])
            ),
            "unexpected-owned-event": lambda document: document["hooks"].update(
                {"FutureEvent": document["hooks"]["PreToolUse"]}
            ),
        }
        for name, mutate in mutations.items():
            with self.subTest(name=name):
                config = self._config("codex", command)
                document = tomllib.loads(config.read_text(encoding="utf-8"))
                mutate(document)

                with self.assertRaises(_InspectionError) as raised:
                    _validate_codex_hook_contract(document, "codex-hooks-v1", str(config))

                self.assertEqual(raised.exception.state, "stale")

    def test_codex_doctor_respects_session_end_contract_boundary(self) -> None:
        runtime = self._runtime()
        command = f'"{runtime}" hook --connector codex'
        for contract, expected_count, has_session_end in (
            ("codex-hooks-v3", 10, False),
            ("codex-hooks-v4", 11, True),
        ):
            with self.subTest(contract=contract):
                config = self._config(
                    "codex",
                    command,
                    codex_contract=contract,
                )
                document = tomllib.loads(config.read_text(encoding="utf-8"))
                self.assertEqual("SessionEnd" in document["hooks"], has_session_end)
                self.assertEqual(
                    doctor_hooks._validate_codex_hook_matrix(
                        document,
                        str(config),
                        contract,
                    ),
                    expected_count,
                )
                _validate_codex_hook_contract(document, contract, str(config))

    def test_codex_doctor_session_start_matcher_respects_contract_boundary(self) -> None:
        runtime = self._runtime()
        command = f'"{runtime}" hook --connector codex'
        legacy_matcher = "startup|resume|clear"
        compact_matcher = legacy_matcher + "|compact"
        for contract, expected_matcher in (
            ("codex-hooks-v1", legacy_matcher),
            ("codex-hooks-v2", legacy_matcher),
            ("codex-hooks-v3", compact_matcher),
            ("codex-hooks-v4", compact_matcher),
        ):
            with self.subTest(contract=contract):
                config = self._config(
                    "codex",
                    command,
                    codex_contract=contract,
                )
                document = tomllib.loads(config.read_text(encoding="utf-8"))
                self.assertEqual(
                    document["hooks"]["SessionStart"][0]["matcher"],
                    expected_matcher,
                )
                doctor_hooks._validate_codex_hook_matrix(
                    document,
                    str(config),
                    contract,
                )

                drifted = json.loads(json.dumps(document))
                drifted["hooks"]["SessionStart"][0]["matcher"] = (
                    compact_matcher
                    if expected_matcher == legacy_matcher
                    else legacy_matcher
                )
                with self.assertRaisesRegex(_InspectionError, "SessionStart matcher"):
                    doctor_hooks._validate_codex_hook_matrix(
                        drifted,
                        str(config),
                        contract,
                    )

    def test_codex_doctor_accepts_exact_event_contract_binding_for_all_tiers(self) -> None:
        runtime = self._runtime()
        command = self._encoded_hook_command(runtime)
        for contract in (
            "codex-hooks-v1",
            "codex-hooks-v2",
            "codex-hooks-v3",
            "codex-hooks-v4",
        ):
            with self.subTest(contract=contract):
                config = self._config(
                    "codex",
                    command,
                    codex_contract=contract,
                )
                document = tomllib.loads(config.read_text(encoding="utf-8"))
                targets: set[str] = set()
                for event in doctor_hooks._codex_hook_specs(contract):
                    handler = document["hooks"][event][0]["hooks"][0]
                    self.assertEqual(handler["command"], handler["command_windows"])
                    target, args, kind = doctor_hooks._command_target(
                        handler["command"],
                        "codex",
                    )
                    self.assertEqual(kind, "direct")
                    self.assertEqual(
                        args,
                        [
                            "hook",
                            "--connector",
                            "codex",
                            "--event",
                            event,
                            "--hook-contract",
                            contract,
                        ],
                    )
                    targets.add(ntpath.normcase(ntpath.normpath(target)))
                self.assertEqual(targets, {ntpath.normcase(ntpath.normpath(str(runtime)))})
                doctor_hooks._validate_codex_hook_matrix(
                    document,
                    str(config),
                    contract,
                )
                _validate_codex_hook_contract(document, contract, str(config))

    def test_codex_doctor_rejects_inexact_event_contract_bindings(self) -> None:
        runtime = self._runtime()
        contract = "codex-hooks-v4"
        config = self._config(
            "codex",
            self._encoded_hook_command(runtime),
            codex_managed=True,
            codex_contract=contract,
        )
        original = tomllib.loads(config.read_text(encoding="utf-8"))
        cases = {
            "wrong-event": self._encoded_hook_command(
                runtime,
                event="PostToolUse",
                contract=contract,
            ),
            "wrong-contract": self._encoded_hook_command(
                runtime,
                event="PreToolUse",
                contract="codex-hooks-v3",
            ),
            "missing-contract": self._encoded_hook_command(
                runtime,
                event="PreToolUse",
            ),
            "unbound": self._encoded_hook_command(runtime),
        }
        for name, replacement in cases.items():
            with self.subTest(name=name):
                document = json.loads(json.dumps(original))
                handler = document["hooks"]["PreToolUse"][0]["hooks"][0]
                handler["command"] = replacement
                handler["command_windows"] = replacement
                self.assertTrue(
                    doctor_hooks._handler_targets_defenseclaw(handler, "codex")
                )
                for validator in (
                    lambda: doctor_hooks._validate_codex_hook_matrix(
                        document,
                        str(config),
                        contract,
                    ),
                    lambda: _validate_codex_hook_contract(
                        document,
                        contract,
                        str(config),
                    ),
                ):
                    with self.assertRaises(_InspectionError) as raised:
                        validator()
                    self.assertEqual(raised.exception.state, "stale")
                    self.assertIn("not bound", raised.exception.detail)

        second_runtime = self.install / "alternate" / "defenseclaw-hook.exe"
        second_runtime.parent.mkdir()
        second_runtime.write_bytes(b"MZsecond-fixture")
        document = json.loads(json.dumps(original))
        replacement = self._encoded_hook_command(
            second_runtime,
            event="PreToolUse",
            contract=contract,
        )
        handler = document["hooks"]["PreToolUse"][0]["hooks"][0]
        handler["command"] = replacement
        handler["command_windows"] = replacement
        for validator in (
            lambda: doctor_hooks._validate_codex_hook_matrix(
                document,
                str(config),
                contract,
            ),
            lambda: _validate_codex_hook_contract(
                document,
                contract,
                str(config),
            ),
        ):
            with self.assertRaisesRegex(_InspectionError, "inconsistent native runtimes"):
                validator()

    def test_codex_command_parser_rejects_future_binding_values(self) -> None:
        runtime = self._runtime()
        current = self._encoded_hook_command(
            runtime,
            event="PreToolUse",
            contract="codex-hooks-v4",
        )
        _target, args, _kind = doctor_hooks._command_target(current, "codex")
        self.assertEqual(args[-4:], ["--event", "PreToolUse", "--hook-contract", "codex-hooks-v4"])

        legacy_event_only = self._encoded_hook_command(
            runtime,
            event="PreToolUse",
        )
        _target, args, _kind = doctor_hooks._command_target(legacy_event_only, "codex")
        self.assertEqual(args[-2:], ["--event", "PreToolUse"])
        _target, args, _kind = doctor_hooks._command_target(
            self._encoded_hook_command(runtime),
            "codex",
        )
        self.assertEqual(args, ["hook", "--connector", "codex"])

        for name, command in (
            (
                "future-event",
                self._encoded_hook_command(
                    runtime,
                    event="FutureEvent",
                    contract="codex-hooks-v4",
                ),
            ),
            (
                "future-contract",
                self._encoded_hook_command(
                    runtime,
                    event="PreToolUse",
                    contract="codex-hooks-v99",
                ),
            ),
            (
                "unsupported-pair",
                self._encoded_hook_command(
                    runtime,
                    event="SessionEnd",
                    contract="codex-hooks-v3",
                ),
            ),
        ):
            with self.subTest(name=name):
                with self.assertRaises(_InspectionError) as raised:
                    doctor_hooks._command_target(command, "codex")
                self.assertEqual(raised.exception.state, "malformed")

    def test_codex_explicitly_disabled_hooks_raise_malformed(self) -> None:
        document = {
            "features": {"hooks": False},
            "hooks": {"PreToolUse": [{"hooks": [{"command": "defenseclaw-hook.exe hook --connector codex"}]}]},
        }

        with self.assertRaises(_InspectionError) as raised:
            _commands_from_hooks(document, "codex")

        self.assertEqual(raised.exception.state, "malformed")
        self.assertIn("explicitly disabled", raised.exception.detail)

    def test_codex_bridge_under_a_typographic_quote_profile(self) -> None:
        """g072 review 3 M3: the bridge for a profile like C:\\Users\\O\u2019Brien is current and owned.

        Go doubles every PowerShell single quote of the launcher path (the
        fixture renders the same text: tests/test_powershell_quote_golden.py).
        The render of releases before 1.0.9, the typographic quote not
        doubled, stays DefenseClaw's and is stale, so doctor says run setup
        rather than calling it foreign.
        """
        for quote in "\u2018\u2019\u201a\u201b":
            with self.subTest(quote=f"U+{ord(quote):04X}"):
                self.profile = self.root / f"O{quote}Brien {ord(quote):04X}"
                self.install = self.profile / "DefenseClaw Install"
                self.data = self.profile / ".defenseclaw"
                self.install.mkdir(parents=True)
                self.data.mkdir()
                runtime = self._runtime()
                command = self._encoded_hook_command(runtime)
                self.assertIn(quote * 2, _decoded_bridge(command))

                check = self._validate("codex", self._config("codex", command, codex_features=False))
                self.assertEqual(check.state, "healthy", check.detail)

                script = powershell_literal_before_typographic_quotes(_decoded_bridge(command))
                before = command.rsplit(" ", 1)[0] + " " + base64.b64encode(script.encode("utf-16-le")).decode()
                check = self._validate("codex", self._config("codex", before, codex_features=False))
                self.assertEqual(check.state, "stale", check.detail)
                self.assertIn("written before 1.0.9", check.detail)
                self.assertEqual(ntpath.normcase(check.target), ntpath.normcase(str(runtime)))

    def test_codex_file_with_one_pre_typographic_quote_entry_is_stale(self) -> None:
        """g072 review 4 S1: every hook command is checked, not only the first.

        A hand-merged or partly rewritten file whose first entry is current and
        whose last entry is the pre-1.0.9 render does not read healthy.
        """
        quote = "\u2019"
        self.profile = self.root / f"O{quote}Brien mixed"
        self.install = self.profile / "DefenseClaw Install"
        self.data = self.profile / ".defenseclaw"
        self.install.mkdir(parents=True)
        self.data.mkdir()
        runtime = self._runtime()
        last_event = list(doctor_hooks._codex_hook_specs("codex-hooks-v1"))[-1]
        bind_current = self._bind_codex_fixture_command
        rewritten: list[str] = []

        def bind(command: str, event: str, contract: str) -> str:
            bound = bind_current(command, event, contract)
            if event != last_event:
                return bound

            def before(match: re.Match[str]) -> str:
                script = base64.b64decode(match.group(1)).decode("utf-16-le")
                self.assertIn(quote * 2, script)
                old = powershell_literal_before_typographic_quotes(script)
                rewritten.append(event)
                return "-EncodedCommand " + base64.b64encode(old.encode("utf-16-le")).decode()

            return re.sub(r"-EncodedCommand ([A-Za-z0-9+/=]+)", before, bound)

        self._bind_codex_fixture_command = bind  # type: ignore[method-assign]
        try:
            config = self._config("codex", self._encoded_hook_command(runtime), codex_features=False)
        finally:
            del self._bind_codex_fixture_command
        self.assertTrue(rewritten, "the last event holds the pre-1.0.9 render")

        check = self._validate("codex", config)
        self.assertEqual(check.state, "stale", check.detail)
        self.assertIn("written before 1.0.9", check.detail)

    def test_healthy_codex_synchronous_encoded_invocation(self) -> None:
        runtime = self._runtime()
        command = self._encoded_hook_command(runtime)
        config = self._config("codex", command, codex_features=False)

        check = self._validate("codex", config)

        self.assertEqual(check.state, "healthy", check.detail)
        self.assertIn("Windows-native executable", check.detail)

    def test_codex_legacy_non_waiting_encoded_invocation_requires_repair(self) -> None:
        runtime = self._runtime()
        command = self._encoded_hook_command(runtime, legacy=True)
        config = self._config("codex", command, codex_features=False)

        check = self._validate("codex", config)

        self.assertEqual(check.state, "stale", check.detail)
        self.assertIn("legacy non-waiting launcher", check.detail)
        self.assertIn("repair", check.detail)

    def test_codex_unqualified_start_process_invocation_requires_repair(self) -> None:
        runtime = self._runtime()
        command = self._encoded_hook_command(runtime, unqualified=True)
        config = self._config("codex", command, codex_features=False)

        check = self._validate("codex", config)

        self.assertEqual(check.state, "stale", check.detail)
        self.assertIn("unqualified Start-Process launcher", check.detail)
        self.assertIn("repair", check.detail)

    def test_codex_start_process_invocation_requires_repair(self) -> None:
        runtime = self._runtime()
        command = self._encoded_hook_command(runtime, start_process=True)
        config = self._config("codex", command, codex_features=False)

        check = self._validate("codex", config)

        self.assertEqual(check.state, "stale", check.detail)
        self.assertIn("loses the status of a hook that exits at once", check.detail)
        self.assertIn("repair", check.detail)
        self.assertTrue(doctor_hooks._managed_hook_command(command, "codex"))

    def test_codex_awaited_bridge_without_constrained_language_fail_closed_requires_repair(self) -> None:
        runtime = self._runtime()
        command = self._encoded_hook_command(runtime, constrained_fail_open=True)
        config = self._config("codex", command, codex_features=False)

        check = self._validate("codex", config)

        self.assertEqual(check.state, "stale", check.detail)
        self.assertIn("exits 0 in Constrained Language mode", check.detail)
        self.assertIn("repair", check.detail)
        self.assertTrue(doctor_hooks._managed_hook_command(command, "codex"))

    def test_codex_command_windows_encoded_invocation_without_feature_override(self) -> None:
        runtime = self._runtime()
        command = self._encoded_hook_command(runtime)
        config = self._config(
            "codex",
            f'"{runtime}" hook --connector codex',
            windows_command=command,
            codex_features=False,
        )

        check = self._validate("codex", config)
        self.assertEqual(check.state, "stale", check.detail)
        self.assertIn("not byte-identical", check.detail)

    def test_codex_encoded_obsolete_gateway_is_classified_as_stale(self) -> None:
        legacy = self._runtime("defenseclaw-gateway.exe")
        command = self._encoded_hook_command(legacy)
        config = self._config(
            "codex",
            command,
            windows_command=command,
            codex_features=False,
        )

        check = self._validate("codex", config)
        self.assertEqual(check.state, "stale", check.detail)
        self.assertIn("obsolete gateway launcher", check.detail)

    @staticmethod
    def _direct_hook_command(runtime: Path | str, *, event: str = "", contract: str = "") -> str:
        """The direct cmd.exe Codex command Setup writes (windowsCmdDirectHookCommand, GAP-1908)."""
        arguments = ["hook", "--connector", "codex"]
        if event:
            arguments += ["--event", event]
        if contract:
            arguments += ["--hook-contract", contract]
        return doctor_hooks._windows_system_cmd_path() + " /d /v:off /c \"" + str(runtime) + "\" " + " ".join(arguments)

    def test_healthy_codex_direct_cmd_invocation(self) -> None:
        # GAP-2543 / GAP-2542: Setup writes this form for the default launcher
        # path; Doctor, Setup readiness and fail-mode read it as DefenseClaw-owned.
        runtime = self._runtime()
        config = self._config("codex", self._direct_hook_command(runtime), codex_features=False)

        check = self._validate("codex", config)

        self.assertEqual(check.state, "healthy", check.detail)
        self.assertIn("Windows-native executable", check.detail)
        bound = self._direct_hook_command(runtime, event="PreToolUse", contract="codex-hooks-v4")
        self.assertTrue(doctor_hooks._managed_hook_command(bound, "codex"))
        target, args, kind = doctor_hooks._command_target(bound, "codex")
        self.assertEqual(target, str(runtime))
        self.assertEqual(args, ["hook", "--connector", "codex", "--event", "PreToolUse", "--hook-contract", "codex-hooks-v4"])
        self.assertEqual(kind, "direct")

    def test_codex_direct_cmd_with_unsupported_contract_stays_owned_for_repair(self) -> None:
        runtime = self._runtime()
        command = self._direct_hook_command(runtime, event="PreToolUse", contract="codex-hooks-v99")

        with self.assertRaises(_InspectionError) as raised:
            doctor_hooks._command_target(command, "codex")

        self.assertEqual(raised.exception.state, "malformed")
        self.assertTrue(doctor_hooks._managed_hook_command(command, "codex"))

    def test_codex_direct_cmd_lookalikes_stay_foreign(self) -> None:
        runtime = self._runtime()
        current = self._direct_hook_command(runtime, event="PreToolUse", contract="codex-hooks-v4")
        system_cmd = doctor_hooks._windows_system_cmd_path()
        quoted = "\"" + str(runtime) + "\""
        lookalikes = {
            "other-cmd": current.replace(system_cmd, r"C:\Tools\cmd.exe", 1),
            "bare-cmd": current.replace(system_cmd, "cmd.exe", 1),
            "quoted-cmd": current.replace(system_cmd, "\"" + system_cmd + "\"", 1),
            "autorun": current.replace(" /d /v:off /c ", " /v:off /c ", 1),
            "delayed-expansion": current.replace("/v:off", "/v:on", 1),
            "keep-shell": current.replace(" /c ", " /k ", 1),
            "extra-space": current.replace(" /c ", " /c  ", 1),
            "unquoted-launcher": current.replace(quoted, str(runtime), 1),
            "chained": current + " & calc.exe",
            "env-expansion": current.replace("PreToolUse", "%PreToolUse%", 1),
            "bang-expansion": current.replace("PreToolUse", "!PreToolUse!", 1),
            "call-operator": "& " + current,
            "env-prefix": "set NoDefaultCurrentDirectoryInExePath=1&& " + current,
            "other-launcher": current.replace(quoted, "\"" + str(self._runtime("other-hook.exe")) + "\"", 1),
            "other-connector": current.replace("--connector codex", "--connector claudecode", 1),
        }
        for name, command in lookalikes.items():
            with self.subTest(name=name):
                self.assertNotEqual(command, current)
                self.assertFalse(doctor_hooks._managed_hook_command(command, "codex"))

    def test_codex_guarded_cmd_invocation_reads_as_the_launcher_beside_the_guard(self) -> None:
        # rel-1-0-6 GAP-0676: on the events Codex can block, Setup starts the
        # one-line guard program, which runs the defenseclaw-hook.exe beside it
        # and answers Codex's block when that launcher cannot start.
        runtime = self._runtime()
        guard = self._runtime("defenseclaw-hook-guard.exe")
        bound = ["hook", "--connector", "codex", "--event", "PreToolUse", "--hook-contract", "codex-hooks-v4"]
        command = (
            doctor_hooks._windows_system_cmd_path()
            + " /d /v:off /c \""
            + str(guard)
            + "\" launcher-guard-sibling "
            + " ".join(bound)
        )
        self.assertTrue(doctor_hooks._managed_hook_command(command, "codex"))
        target, args, kind = doctor_hooks._command_target(command, "codex")
        self.assertEqual((target, args, kind), (str(runtime), bound, "direct"))
        for name, lookalike in {
            "other guard program": command.replace("defenseclaw-hook-guard.exe", "other-guard.exe", 1),
            "launcher-guard argv": command.replace("launcher-guard-sibling", "launcher-guard", 1),
        }.items():
            with self.subTest(name=name):
                try:
                    observed = doctor_hooks._command_target(lookalike, "codex")[:2]
                except _InspectionError:
                    continue
                self.assertNotEqual(observed, (str(runtime), bound))

    @staticmethod
    def _devin_bash(program: Path | str, *args: str) -> str:
        """windowsDevinBashHookCommand of program, and the guarded form's argv (rel-1-0-6 GAP-0676)."""
        word = "'" + str(program).replace("\\", "/").replace("'", "'\\''") + "'"
        return " ".join([word, *args, "hook", "--connector", "devin"])

    def _devin_guarded_config(self, commands: dict[str, str] | None = None) -> tuple[Path, Path, Path]:
        """A Devin config whose block events start the guard beside the launcher, as per-user Setup writes it."""
        runtime = self._runtime()
        guard = self._runtime("defenseclaw-hook-guard.exe")
        events: dict[str, list[dict[str, object]]] = {}
        for event in doctor_hooks._DEVIN_EVENTS:
            if commands and event in commands:
                command = commands[event]
            elif event in {"PreToolUse", "PermissionRequest", "UserPromptSubmit"}:
                command = self._devin_bash(guard, "launcher-guard-devin", event)
            else:
                command = self._devin_bash(runtime)
            events[event] = [{"matcher": "", "hooks": [{"type": "command", "command": command, "timeout": 10}]}]
        config = self.profile / ".devin" / "hooks.json"
        config.parent.mkdir(parents=True, exist_ok=True)
        config.write_text(json.dumps({"hooks": events}), encoding="utf-8")
        self._lock("devin", config)
        return config, runtime, guard

    def test_devin_guarded_matrix_is_healthy_and_reads_as_the_launcher(self) -> None:
        # rel-1-0-6 GAP-0676: PreToolUse, PermissionRequest and UserPromptSubmit
        # start the guard beside the launcher the other events start.
        config, runtime, guard = self._devin_guarded_config()
        guarded = self._devin_bash(guard, "launcher-guard-devin", "PreToolUse")

        check = self._validate("devin", config)

        self.assertEqual(check.state, "healthy", check.detail)
        self.assertIn("entries=8", check.detail)
        self.assertEqual(check.command, self._devin_bash(runtime))
        self.assertTrue(doctor_hooks._managed_hook_command(guarded, "devin"))
        # The guarded start names the launcher in Devin's forward-slash bash
        # word; compare it as a path, as the other Devin target tests do.
        target, args, kind = doctor_hooks._command_target(guarded, "devin")
        self.assertEqual(os.path.normcase(target), os.path.normcase(str(runtime)))
        self.assertEqual((args, kind), (["hook", "--connector", "devin"], "direct"))

    def test_devin_guarded_matrix_refuses_other_events_tokens_folders_and_launchers(self) -> None:
        other = self.install / "Other"
        other.mkdir()
        (other / "defenseclaw-hook.exe").write_bytes(b"MZfixture")
        (other / "defenseclaw-hook-guard.exe").write_bytes(b"MZguard")
        guard = self.install / "defenseclaw-hook-guard.exe"
        for name, commands, expected in (
            ("guard on Stop", {"Stop": self._devin_bash(guard, "launcher-guard-devin", "Stop")}, "Devin Stop starts"),
            (
                "event token",
                {"PreToolUse": self._devin_bash(guard, "launcher-guard-devin", "PermissionRequest")},
                "for event 'PermissionRequest'",
            ),
            (
                "guard in another folder",
                {
                    "PreToolUse": self._devin_bash(
                        other / "defenseclaw-hook-guard.exe", "launcher-guard-devin", "PreToolUse"
                    )
                },
                "inconsistent commands",
            ),
            ("mixed launchers", {"Stop": self._devin_bash(other / "defenseclaw-hook.exe")}, "inconsistent commands"),
        ):
            with self.subTest(name=name):
                config, _runtime, _guard = self._devin_guarded_config(commands)

                check = self._validate("devin", config)

                self.assertEqual(check.state, "stale", check.detail)
                self.assertIn(expected, check.detail)

    def _antigravity_guarded_config(self) -> tuple[Path, Path, Path]:
        install = self.root / "Install"
        install.mkdir(parents=True, exist_ok=True)
        runtime = install / "defenseclaw-hook.exe"
        runtime.write_bytes(b"MZ" + b"\x00" * 64)
        guard = install / "defenseclaw-hook-guard.exe"
        guard.write_bytes(b"MZ" + b"\x00" * 64)
        document: dict[str, object] = {}
        for event, uses_matcher in doctor_hooks._ANTIGRAVITY_REQUIRED_HOOKS.items():
            if event == "PreToolUse":
                command = f"{guard} launcher-guard-antigravity PreToolUse hook --connector antigravity --event PreToolUse"
            else:
                command = f"{runtime} hook --connector antigravity --event {event}"
            handler = {"type": "command", "command": command, "timeout": doctor_hooks._ANTIGRAVITY_GUARD.timeout}
            entry = {"matcher": "*", "hooks": [handler]} if uses_matcher else handler
            document[f"defenseclaw-antigravity-{event.lower()}"] = {event: [entry]}
        config = self.profile / ".gemini" / "config" / "hooks.json"
        config.parent.mkdir(parents=True, exist_ok=True)
        config.write_text(json.dumps(document), encoding="utf-8")
        self._lock("antigravity", config)
        return config, guard, install

    def test_antigravity_direct_and_guarded_native_hooks_pass_and_detect_bad_guard(self) -> None:
        # Issue #1553: per-user Windows Antigravity with a whitespace-free
        # launcher path runs defenseclaw-hook-guard.exe on PreToolUse and
        # defenseclaw-hook.exe directly on non-block events (no PowerShell).
        config, guard, install = self._antigravity_guarded_config()
        prev_install = self.install
        self.install = install
        self.addCleanup(setattr, self, "install", prev_install)
        check = self._validate("antigravity", config)
        self.assertEqual(check.state, "healthy", check.detail)
        record = self.data / "installer" / "binaries.sha256"
        record.parent.mkdir(exist_ok=True)
        record.write_text(f"{hashlib.sha256(guard.read_bytes()).hexdigest()}  defenseclaw-hook-guard.exe\n")
        self.assertEqual(self._validate("antigravity", config).state, "healthy")
        record.write_text(f"{'ab' * 32}  defenseclaw-hook-guard.exe\n")
        altered = self._validate("antigravity", config)
        self.assertEqual(altered.state, "guard-unusable", altered.detail)
        self.assertIn("Antigravity prompts and tool calls may run without DefenseClaw", altered.detail)
        record.unlink()
        guard.unlink()
        missing = self._validate("antigravity", config)
        self.assertEqual(missing.state, "guard-unusable", missing.detail)
        self.assertIn("defenseclaw-gateway restart", missing.repair)
        self.assertIn("defenseclaw setup antigravity", missing.repair)
        guard.mkdir()
        folder = self._validate("antigravity", config)
        self.assertEqual(folder.state, "guard-unusable", folder.detail)
        self.assertIn("is not a regular file", folder.detail)
        guard.rmdir()
        # A guard subcommand on a non-block event must not be accepted.
        bad_stop = f"{guard} launcher-guard-antigravity Stop hook --connector antigravity --event Stop"
        self.assertIsNone(doctor_hooks._antigravity_guarded_start(bad_stop))
        with self.assertRaises(_InspectionError):
            doctor_hooks._windows_antigravity_binding("Stop", bad_stop)

    def _codex_guarded_config(self) -> tuple[Path, Path]:
        guard = self._runtime("defenseclaw-hook-guard.exe")
        self._runtime()
        command = (
            doctor_hooks._windows_system_cmd_path()
            + " /d /v:off /c \""
            + str(guard)
            + '" launcher-guard-sibling hook --connector codex'
        )
        return self._config("codex", command, codex_features=False), guard

    def test_unusable_hook_guard_of_a_guarded_entry_fails_doctor(self) -> None:
        # rel-1-0-6 GAP-0676 S4: a missing, non-regular or altered guard lets
        # the calls it starts run uninspected while doctor said healthy.
        for connector in ("codex", "devin"):
            with self.subTest(connector=connector, case="present"):
                if connector == "codex":
                    config, guard = self._codex_guarded_config()
                else:
                    config, _runtime, guard = self._devin_guarded_config()
                check = self._validate(connector, config)
                self.assertEqual(check.state, "healthy", check.detail)
            shown = str(guard) if connector == "codex" else str(guard).replace("\\", "/")
            agent = {"codex": "Codex", "devin": "Devin"}[connector]
            record = self.data / "installer" / "binaries.sha256"
            record.parent.mkdir(exist_ok=True)
            with self.subTest(connector=connector, case="recorded digest"):
                record.write_text(f"{hashlib.sha256(guard.read_bytes()).hexdigest()}  defenseclaw-hook-guard.exe\n")
                self.assertEqual(self._validate(connector, config).state, "healthy")
            with self.subTest(connector=connector, case="altered"):
                record.write_text(f"{'0' * 64}  defenseclaw-gateway.exe\n{'ab' * 32}  defenseclaw-hook-guard.exe\n")
                check = self._validate(connector, config)
                self.assertEqual(check.state, "guard-unusable", check.detail)
                self.assertIn(
                    f"the DefenseClaw hook guard {shown} does not match the copy the installer recorded, "
                    f"so {agent} prompts and tool calls may run without DefenseClaw",
                    check.detail,
                )
                self.assertIn("installer again", check.repair)
            record.unlink()
            guard.unlink()
            with self.subTest(connector=connector, case="missing"):
                check = self._validate(connector, config)
                self.assertEqual(check.state, "guard-unusable", check.detail)
                self.assertIn(
                    f"the DefenseClaw hook guard {shown} is missing, "
                    f"so {agent} prompts and tool calls run without DefenseClaw",
                    check.detail,
                )
                self.assertIn("defenseclaw-gateway restart", check.repair)
                self.assertIn(f"defenseclaw setup {connector}", check.repair)
                result = _DoctorResult(passive=True, quiet=True)
                with patch.object(cmd_doctor, "_windows_native_hook_check", return_value=check):
                    cmd_doctor._check_windows_native_hooks(self.cfg, connector, f"{agent} hooks", result)
                self.assertEqual(result.checks[-1]["status"], "fail")
                self.assertEqual(result.checks[-1]["remediation"], check.repair)
            guard.mkdir()
            with self.subTest(connector=connector, case="folder"):
                check = self._validate(connector, config)
                self.assertEqual(check.state, "guard-unusable", check.detail)
                self.assertIn(f"the DefenseClaw hook guard {shown} is not a regular file", check.detail)
                self.assertIn("installer again", check.repair)
            guard.rmdir()

    def test_bridge_that_answers_a_launcher_that_cannot_start_is_owned_and_exact(self) -> None:
        # rel-1-0-6 GAP-0676: the per-user bridge answers a launcher that
        # cannot start with the agent's block; doctor accepts only the exact
        # answer Setup renders.
        runtime = self._runtime()
        for connector, event, contract in (
            ("codex", "PreToolUse", "codex-hooks-v4"),
            ("codex", "UserPromptSubmit", "codex-hooks-v1"),
            ("antigravity", "PreToolUse", ""),
        ):
            with self.subTest(connector=connector, event=event):
                answer = doctor_hooks._launcher_start_answer(connector, event, contract)
                self.assertIsNotNone(answer)
                self.assertIn("hook launcher cannot start", answer)
                command = self._encoded_hook_command(
                    runtime, connector, event=event, contract=contract, start_answer=answer
                )
                target, args, kind = doctor_hooks._command_target(command, connector)
                self.assertEqual((target, kind), (str(runtime), "direct"))
                self.assertIn(event, args)
                edited = self._encoded_hook_command(
                    runtime, connector, event=event, contract=contract, start_answer=answer.replace("exit 0", "exit 2")
                )
                with self.assertRaises(_InspectionError) as raised:
                    doctor_hooks._command_target(edited, connector)
                self.assertEqual(raised.exception.state, "malformed")
        # The answer Go Setup renders (the shared Antigravity/Devin golden) is
        # the one doctor expects, byte for byte.
        golden = json.loads(
            (
                Path(__file__).resolve().parents[2]
                / "internal"
                / "gateway"
                / "connector"
                / "testdata"
                / "antigravity_devin_hooks.json"
            ).read_text(encoding="utf-8")
        )
        hooks = golden["files"]["antigravity_windows"]["healthy"]
        rendered = hooks["defenseclaw-antigravity-pretooluse"]["PreToolUse"][0]["hooks"][0]["command"]
        encoded = rendered.rsplit(" ", 1)[1]
        script = base64.b64decode(encoded).decode("utf-16-le")
        match = doctor_hooks._awaited_hook_bridge_match(script, "antigravity")
        self.assertIsNotNone(match, script)
        self.assertEqual(match.group("answer"), doctor_hooks._launcher_start_answer("antigravity", "PreToolUse", ""))
        self.assertIsNone(doctor_hooks._launcher_start_answer("codex", "Stop", "codex-hooks-v4"))
        self.assertIsNone(doctor_hooks._launcher_start_answer("antigravity", "Stop", ""))
        self.assertEqual(
            doctor_hooks._launcher_start_answer("kiro", "", ""),
            "try { [Console]::Error.WriteLine('DefenseClaw blocked this: its Kiro hook launcher cannot start. "
            "Run the DefenseClaw installer again to repair it.') } catch { Microsoft.PowerShell.Utility\\Write-Error "
            "-Message 'DefenseClaw blocked this: its Kiro hook launcher cannot start. "
            "Run the DefenseClaw installer again to repair it.' -ErrorAction Continue }; exit 2",
        )

    @unittest.skipUnless(os.name == "nt", "Windows Codex registration root proof")
    def test_setup_finds_direct_cmd_codex_hooks_as_root_proof(self) -> None:
        from defenseclaw.commands import cmd_setup

        runtime = self._runtime()
        for name, command, expected in (
            ("direct", self._direct_hook_command(runtime, event="PreToolUse", contract="codex-hooks-v4"), True),
            ("lookalike", self._direct_hook_command(runtime, event="PreToolUse", contract="codex-hooks-v4") + " & x", False),
        ):
            with self.subTest(name=name):
                path = self.root / f"{name}.toml"
                escaped = command.replace("\\", "\\\\").replace("\"", "\\\"")
                path.write_text(
                    "[[hooks.PreToolUse]]\n[[hooks.PreToolUse.hooks]]\ntype = \"command\"\n"
                    f"command_windows = \"{escaped}\"\n",
                    encoding="utf-8",
                )
                self.assertEqual(cmd_setup._codex_config_has_managed_hooks(str(path), str(self.data)), expected)

    def test_claude_rejects_cmd_and_bat_exec_registrations(self) -> None:
        for extension in (".cmd", ".bat"):
            with self.subTest(extension=extension):
                runtime = self._runtime(f"defenseclaw-hook{extension}")
                config = self._config("claudecode", f'"{runtime}" hook --connector claudecode')
                check = self._validate("claudecode", config, pathext=".EXE;.CMD;.BAT")
                self.assertEqual(check.state, "stale", check.detail)
                self.assertIn(extension, check.detail)
                self.assertIn("repair", check.detail)

    def test_healthy_powershell_exec_registration(self) -> None:
        runtime = self._runtime(
            "defenseclaw-hook.ps1",
            b"# defenseclaw-managed-hook v6\n# passive wrapper fixture\n",
        )
        command = f'powershell.exe -NoProfile -NonInteractive -File "{runtime}" hook --connector claudecode'
        config = self._config("claudecode", command)
        check = self._validate("claudecode", config)
        self.assertEqual(check.state, "healthy", check.detail)
        self.assertIn("Windows-native PowerShell", check.detail)

    def test_claude_shell_form_requires_explicit_powershell(self) -> None:
        runtime = self._runtime(
            "defenseclaw-hook.ps1",
            b"# defenseclaw-managed-hook v6\n# passive wrapper fixture\n",
        )
        command = f"& '{runtime}' hook --connector claudecode"
        config = self._config("claudecode", command)

        unqualified = self._validate("claudecode", config)
        self.assertEqual(unqualified.state, "stale", unqualified.detail)
        self.assertIn("Git Bash", unqualified.detail)

        document = json.loads(config.read_text(encoding="utf-8"))
        for entries in document["hooks"].values():
            entries[0]["hooks"][0]["shell"] = "powershell"
        config.write_text(json.dumps(document), encoding="utf-8")

        explicit = self._validate("claudecode", config)
        self.assertEqual(explicit.state, "healthy", explicit.detail)
        self.assertIn("Windows-native PowerShell", explicit.detail)

    def test_claude_explicit_powershell_shell_requires_call_operator(self) -> None:
        runtime = self._runtime()
        config = self._config("claudecode", f'"{runtime}" hook --connector claudecode')
        document = json.loads(config.read_text(encoding="utf-8"))
        for entries in document["hooks"].values():
            handler = entries[0]["hooks"][0]
            handler["command"] = f'"{runtime}" hook --connector claudecode'
            handler.pop("args")
            handler["shell"] = "powershell"
        config.write_text(json.dumps(document), encoding="utf-8")

        check = self._validate("claudecode", config)
        self.assertEqual(check.state, "stale", check.detail)
        self.assertIn("native hook runtime", check.detail)

    def test_claude_rejects_unqualified_powershell_shell_form(self) -> None:
        runtime = self._runtime(
            "defenseclaw-hook.ps1",
            b"# defenseclaw-managed-hook v6\n# passive wrapper fixture\n",
        )
        command = f'powershell.exe -NoProfile -NonInteractive -File "{runtime}" hook --connector claudecode'
        config = self._config("claudecode", command)
        document = json.loads(config.read_text(encoding="utf-8"))
        for entries in document["hooks"].values():
            handler = entries[0]["hooks"][0]
            handler["command"] = command
            handler.pop("args")
        config.write_text(json.dumps(document), encoding="utf-8")

        check = self._validate("claudecode", config)
        self.assertEqual(check.state, "stale", check.detail)
        self.assertIn("Git Bash", check.detail)

    def test_powershell_registration_rejects_unsafe_launcher_switches(self) -> None:
        runtime = self._runtime(
            "defenseclaw-hook.ps1",
            b"# defenseclaw-managed-hook v6\n# passive wrapper fixture\n",
        )
        for switch, value in (("-Command", "ignored"), ("-EncodedCommand", "Zg==")):
            with self.subTest(switch=switch):
                command = (
                    f"powershell.exe -NoProfile -NonInteractive {switch} {value} "
                    f'-File "{runtime}" hook --connector claudecode'
                )
                config = self._config("claudecode", command)
                check = self._validate("claudecode", config)
                self.assertEqual(check.state, "malformed")
                self.assertIn("unsupported launcher arguments", check.detail)

    def test_stale_wrapper_version_is_rejected(self) -> None:
        runtime = self._runtime("defenseclaw-hook.cmd", b"rem defenseclaw-managed-hook v5\r\n")
        config = self._config("codex", f'"{runtime}" hook --connector codex')
        check = self._validate("codex", config)
        self.assertEqual(check.state, "stale")
        self.assertIn("expected v6", check.detail)

    def test_unrelated_foreign_hook_is_preserved_beside_managed_hook(self) -> None:
        runtime = self._runtime()
        managed = f'"{runtime}" hook --connector claudecode'
        config = self._config("claudecode", managed, extra_command='"C:\\Tools\\formatter.exe" --quiet')
        check = self._validate("claudecode", config)
        self.assertEqual(check.state, "healthy", check.detail)

    def test_codex_complete_contract_allows_unrelated_foreign_hook(self) -> None:
        runtime = self._runtime()
        managed = f'"{runtime}" hook --connector codex'
        config = self._config("codex", managed, extra_command='"C:\\Tools\\formatter.exe" --quiet')

        check = self._validate("codex", config)

        self.assertEqual(check.state, "healthy", check.detail)

    def test_foreign_hook_with_managed_text_is_not_classified_as_owned(self) -> None:
        runtime = self._runtime()
        managed = f'"{runtime}" hook --connector claudecode'
        foreign = '"C:\\Tools\\formatter.exe" --label "hook --connector claudecode"'
        config = self._config("claudecode", managed, extra_command=foreign)

        check = self._validate("claudecode", config)

        self.assertEqual(check.state, "healthy", check.detail)

    def test_claude_versioned_directory_added_contracts_are_exact(self) -> None:
        runtime = self._runtime()
        command = f'"{runtime}" hook --connector claudecode'

        v1_config = self._config(
            "claudecode",
            command,
            claude_contract="claudecode-hooks-v1",
        )
        v1_document = json.loads(v1_config.read_text(encoding="utf-8"))
        self.assertEqual(len(v1_document["hooks"]), 28)
        self.assertNotIn("DirectoryAdded", v1_document["hooks"])
        v1_check = self._validate("claudecode", v1_config)
        self.assertEqual(v1_check.state, "healthy", v1_check.detail)

        v2_config = self._config(
            "claudecode",
            command,
            claude_contract="claudecode-hooks-v2",
        )
        v2_document = json.loads(v2_config.read_text(encoding="utf-8"))
        self.assertEqual(len(v2_document["hooks"]), 29)
        directory_group = v2_document["hooks"]["DirectoryAdded"][0]
        self.assertNotIn("matcher", directory_group)
        directory_handler = directory_group["hooks"][0]
        self.assertEqual(directory_handler["timeout"], 30)
        self.assertNotIn("async", directory_handler)
        v2_check = self._validate("claudecode", v2_config)
        self.assertEqual(v2_check.state, "healthy", v2_check.detail)
        self.assertIn("entries=29", v2_check.detail)

        v2_document["hooks"].pop("DirectoryAdded")
        v2_config.write_text(json.dumps(v2_document), encoding="utf-8")
        missing = self._validate("claudecode", v2_config)
        self.assertEqual(missing.state, "stale", missing.detail)
        self.assertIn("DirectoryAdded", missing.detail)

        v1_config = self._config(
            "claudecode",
            command,
            claude_contract="claudecode-hooks-v1",
        )
        v1_document = json.loads(v1_config.read_text(encoding="utf-8"))
        v1_document["hooks"]["DirectoryAdded"] = [directory_group]
        v1_config.write_text(json.dumps(v1_document), encoding="utf-8")
        unexpected = self._validate("claudecode", v1_config)
        self.assertEqual(unexpected.state, "stale", unexpected.detail)
        self.assertIn("unexpected Claude Code event DirectoryAdded", unexpected.detail)

    def test_claude_requires_complete_broad_hook_contract_with_exact_execution_modes(self) -> None:
        runtime = self._runtime()
        command = f'"{runtime}" hook --connector claudecode'
        mutations = {
            "notification-only": lambda document: document.update(
                {"hooks": {"Notification": document["hooks"]["Notification"]}}
            ),
            "missing-pretooluse": lambda document: document["hooks"].pop("PreToolUse"),
            "narrow-pretooluse": lambda document: document["hooks"]["PreToolUse"][0].update({"matcher": "Bash"}),
            "whitespace-pretooluse": lambda document: document["hooks"]["PreToolUse"][0].update({"matcher": " * "}),
            "async-pretooluse": lambda document: document["hooks"]["PreToolUse"][0]["hooks"][0].update({"async": True}),
            "sync-message-display": lambda document: document["hooks"]["MessageDisplay"][0]["hooks"][0].update(
                {"async": False}
            ),
            "async-rewake-pretooluse": lambda document: document["hooks"]["PreToolUse"][0]["hooks"][0].update(
                {"asyncRewake": True}
            ),
            "async-rewake-message-display": lambda document: document["hooks"]["MessageDisplay"][0]["hooks"][0].update(
                {"asyncRewake": True}
            ),
            "non-command-pretooluse": lambda document: document["hooks"]["PreToolUse"][0]["hooks"][0].update(
                {"type": "http"}
            ),
            "conditional-pretooluse": lambda document: document["hooks"]["PreToolUse"][0]["hooks"][0].update(
                {"if": "Bash(git *)"}
            ),
        }
        for name, mutate in mutations.items():
            with self.subTest(name=name):
                config = self._config("claudecode", command)
                document = json.loads(config.read_text(encoding="utf-8"))
                mutate(document)
                config.write_text(json.dumps(document), encoding="utf-8")
                check = self._validate("claudecode", config)
                self.assertNotEqual(check.state, "healthy", check.detail)
                self.assertIn("repair", check.detail)

    def test_claude_accepts_effective_matcher_supersets_and_ignored_matchers(self) -> None:
        runtime = self._runtime()
        command = f'"{runtime}" hook --connector claudecode'
        mutations = {
            "file-changed-superset": lambda document: document["hooks"]["FileChanged"][0].update(
                {"matcher": document["hooks"]["FileChanged"][0]["matcher"] + "|README.md"}
            ),
            "stop-matcher-is-ignored": lambda document: document["hooks"]["Stop"][0].update(
                {"matcher": "ignored-by-claude"}
            ),
        }
        for name, mutate in mutations.items():
            with self.subTest(name=name):
                config = self._config("claudecode", command)
                document = json.loads(config.read_text(encoding="utf-8"))
                mutate(document)
                config.write_text(json.dumps(document), encoding="utf-8")

                check = self._validate("claudecode", config)

                self.assertEqual(check.state, "healthy", check.detail)

    def test_claude_doctor_requires_fork_and_dynamic_file_filter(self) -> None:
        runtime = self._runtime()
        config = self._config("claudecode", f'"{runtime}"')
        document = json.loads(config.read_text(encoding="utf-8"))
        self.assertEqual(
            document["hooks"]["SessionStart"][0]["matcher"],
            "startup|resume|clear|compact|fork",
        )
        self.assertEqual(document["hooks"]["FileChanged"][0]["matcher"], ".+")

        document["hooks"]["SessionStart"][0]["matcher"] = "startup|resume|clear|compact"
        document["hooks"]["FileChanged"][0]["matcher"] = "CLAUDE.md|settings.json"
        config.write_text(json.dumps(document), encoding="utf-8")

        check = self._validate("claudecode", config)
        self.assertEqual(check.state, "stale", check.detail)
        self.assertIn("SessionStart matcher", check.detail)

        document["hooks"]["SessionStart"][0]["matcher"] = "startup|resume|clear|compact|fork"
        config.write_text(json.dumps(document), encoding="utf-8")
        file_filter_check = self._validate("claudecode", config)
        self.assertEqual(file_filter_check.state, "stale", file_filter_check.detail)
        self.assertIn("FileChanged matcher", file_filter_check.detail)

    def test_claude_reports_disable_all_hooks_as_policy_blocked(self) -> None:
        runtime = self._runtime()
        config = self._config("claudecode", f'"{runtime}" hook --connector claudecode')
        document = json.loads(config.read_text(encoding="utf-8"))
        document["disableAllHooks"] = True
        config.write_text(json.dumps(document), encoding="utf-8")

        check = self._validate("claudecode", config)
        self.assertEqual(check.state, "policy-blocked", check.detail)
        self.assertIn("disableAllHooks", check.detail)

    def test_claude_reports_locally_inspectable_managed_policy_blockers(self) -> None:
        runtime = self._runtime()
        command = f'"{runtime}" hook --connector claudecode'
        policy_path = self.root / "managed-settings.json"
        for policy, evidence in (
            ({"allowManagedHooksOnly": True}, "allowManagedHooksOnly"),
            ({"strictPluginOnlyCustomization": ["hooks"]}, "plugins or managed settings"),
            ({"disableAllHooks": True}, "disableAllHooks"),
            ({"policyHelper": "C:\\Program Files\\Policy\\helper.exe"}, "dynamic policyHelper"),
        ):
            with self.subTest(policy=policy):
                config = self._config("claudecode", command)
                policy_path.write_text(json.dumps(policy), encoding="utf-8")
                check = self._validate(
                    "claudecode",
                    config,
                    managed_settings_paths=(str(policy_path),),
                )
                self.assertEqual(check.state, "policy-blocked", check.detail)
                self.assertIn(evidence, check.detail)

    def test_claude_managed_policy_merge_and_precedence_are_applied(self) -> None:
        runtime = self._runtime()
        command = f'"{runtime}" hook --connector claudecode'
        config = self._config("claudecode", command)
        base = self.root / "managed-settings.json"
        dropin = self.root / "20-security.json"
        base.write_text(json.dumps({"strictPluginOnlyCustomization": ["hooks"]}), encoding="utf-8")
        dropin.write_text(json.dumps({"strictPluginOnlyCustomization": ["skills"]}), encoding="utf-8")
        check = self._validate(
            "claudecode",
            config,
            managed_settings_paths=(str(base), str(dropin)),
        )
        self.assertEqual(check.state, "policy-blocked", check.detail)

        document = json.loads(config.read_text(encoding="utf-8"))
        document["disableAllHooks"] = True
        config.write_text(json.dumps(document), encoding="utf-8")
        base.write_text(json.dumps({"disableAllHooks": False}), encoding="utf-8")
        check = self._validate(
            "claudecode",
            config,
            managed_settings_paths=(str(base),),
        )
        self.assertEqual(check.state, "policy-blocked", check.detail)
        self.assertIn("user settings sets disableAllHooks=true", check.detail)

    def test_claude_reads_windows_registry_managed_policy_without_executing_it(self) -> None:
        key = MagicMock()
        key.__enter__.return_value = key
        fake_winreg = SimpleNamespace(
            HKEY_LOCAL_MACHINE=object(),
            KEY_READ=1,
            KEY_WOW64_64KEY=2,
            REG_SZ=3,
            REG_EXPAND_SZ=4,
            OpenKey=MagicMock(return_value=key),
            QueryValueEx=MagicMock(return_value=(json.dumps({"allowManagedHooksOnly": True}), 3)),
        )
        with (
            patch.dict(sys.modules, {"winreg": fake_winreg}),
            patch("defenseclaw.doctor_hooks.os", os_view("nt")),
        ):
            policy = _read_claude_registry_policy("HKEY_LOCAL_MACHINE")
        self.assertEqual(policy, {"allowManagedHooksOnly": True})
        fake_winreg.OpenKey.assert_called_once()

        fake_winreg.QueryValueEx.return_value = ("   ", 3)
        with (
            patch.dict(sys.modules, {"winreg": fake_winreg}),
            patch("defenseclaw.doctor_hooks.os", os_view("nt")),
        ):
            policy = _read_claude_registry_policy("HKEY_LOCAL_MACHINE")
        self.assertIsNone(policy)

    def test_claude_ignores_policy_helper_from_hkcu_user_settings(self) -> None:
        runtime = self._runtime()
        config = self._config("claudecode", f'"{runtime}" hook --connector claudecode')

        def registry_policy(hive_name: str):
            if hive_name == "HKEY_CURRENT_USER":
                return {"policyHelper": "C:\\Users\\me\\untrusted-policy-helper.exe"}
            return None

        with (
            patch("defenseclaw.doctor_hooks._read_claude_registry_policy", side_effect=registry_policy),
            patch("defenseclaw.doctor_hooks._default_claude_managed_settings_paths", return_value=()),
        ):
            check = self._validate("claudecode", config, managed_settings_paths=None)

        self.assertEqual(check.state, "healthy", check.detail)

    def test_claude_workspace_and_cli_sources_follow_precedence(self) -> None:
        runtime = self._runtime()
        config = self._config("claudecode", f'"{runtime}" hook --connector claudecode')
        workspace = self.root / "workspace"
        settings_dir = workspace / ".claude"
        settings_dir.mkdir(parents=True)
        project = settings_dir / "settings.json"
        local = settings_dir / "settings.local.json"
        project.write_text(json.dumps({"disableAllHooks": True}), encoding="utf-8")

        check = self._validate("claudecode", config, workspace_dir=str(workspace))
        self.assertEqual(check.state, "policy-blocked", check.detail)
        self.assertIn(str(project), check.detail)

        local.write_text(json.dumps({"disableAllHooks": False}), encoding="utf-8")
        check = self._validate("claudecode", config, workspace_dir=str(workspace))
        self.assertEqual(check.state, "healthy", check.detail)
        self.assertIn(f"workspace={workspace}", check.detail)

        check = self._validate(
            "claudecode",
            config,
            workspace_dir=str(workspace),
            cli_settings=json.dumps({"disableAllHooks": True}),
        )
        self.assertEqual(check.state, "policy-blocked", check.detail)
        self.assertIn("CLI --settings", check.detail)

    def test_claude_remote_source_replaces_lower_managed_tiers(self) -> None:
        runtime = self._runtime()
        config = self._config("claudecode", f'"{runtime}" hook --connector claudecode')
        managed = self.root / "managed-settings.json"
        managed.write_text(json.dumps({"allowManagedHooksOnly": False}), encoding="utf-8")
        remote = self.root / "remote-settings.json"
        remote.write_text(json.dumps({"allowManagedHooksOnly": True}), encoding="utf-8")

        check = self._validate(
            "claudecode",
            config,
            managed_settings_paths=(str(managed),),
            remote_settings_path=str(remote),
        )
        self.assertEqual(check.state, "policy-blocked", check.detail)
        self.assertIn("remote/server-managed settings", check.detail)
        self.assertIn(str(remote), check.detail)

    def test_claude_policy_helper_only_blocks_when_its_file_tier_is_active(self) -> None:
        runtime = self._runtime()
        config = self._config("claudecode", f'"{runtime}" hook --connector claudecode')
        managed = self.root / "managed-settings.json"
        managed.write_text(
            json.dumps({"policyHelper": {"path": r"C:\Program Files\Policy\helper.exe"}}),
            encoding="utf-8",
        )
        remote = self.root / "remote-settings.json"
        remote.write_text(json.dumps({"allowManagedHooksOnly": False}), encoding="utf-8")

        check = self._validate(
            "claudecode",
            config,
            managed_settings_paths=(str(managed),),
            remote_settings_path=str(remote),
        )
        self.assertEqual(check.state, "healthy", check.detail)
        self.assertIn("remote/server-managed settings", check.detail)

        remote.write_text("{}", encoding="utf-8")
        check = self._validate(
            "claudecode",
            config,
            managed_settings_paths=(str(managed),),
            remote_settings_path=str(remote),
        )
        self.assertEqual(check.state, "policy-blocked", check.detail)
        self.assertIn("dynamic policyHelper", check.detail)
        self.assertIn(str(managed), check.detail)

    def test_claude_managed_enterprise_validates_the_winning_hook_matrix(self) -> None:
        runtime = self._runtime()
        config = self._config("claudecode", f'"{runtime}"')
        document = json.loads(config.read_text(encoding="utf-8"))
        for groups in document["hooks"].values():
            for group in groups:
                for handler in group["hooks"]:
                    handler["args"].append("--enterprise-managed")
        config.write_text(json.dumps(document), encoding="utf-8")

        check = self._validate(
            "claudecode",
            config,
            managed_settings_paths=(str(config),),
            managed_enterprise=True,
        )
        self.assertEqual(check.state, "healthy", check.detail)
        self.assertIn("managed_source=explicit managed settings", check.detail)

        remote = self.root / "remote-settings.json"
        remote.write_text(json.dumps({"model": "remote-wins"}), encoding="utf-8")
        check = self._validate(
            "claudecode",
            config,
            managed_settings_paths=(str(config),),
            remote_settings_path=str(remote),
            managed_enterprise=True,
        )
        self.assertEqual(check.state, "policy-blocked", check.detail)
        self.assertIn("remote/server-managed settings", check.detail)
        self.assertIn("no hooks table", check.detail)

        remote.write_text("{}", encoding="utf-8")
        check = self._validate(
            "claudecode",
            config,
            managed_settings_paths=(str(config),),
            remote_settings_path=str(remote),
            managed_enterprise=True,
        )
        self.assertEqual(check.state, "healthy", check.detail)
        self.assertIn("managed_source=explicit managed settings", check.detail)

    def test_claude_managed_enterprise_rejects_hkcu_hook_authority(self) -> None:
        runtime = self._runtime()
        config = self._config("claudecode", f'"{runtime}"')
        document = json.loads(config.read_text(encoding="utf-8"))
        for groups in document["hooks"].values():
            for group in groups:
                for handler in group["hooks"]:
                    handler["args"].append("--enterprise-managed")

        def registry_policy(hive_name: str):
            return document if hive_name == "HKEY_CURRENT_USER" else None

        with (
            patch("defenseclaw.doctor_hooks._read_claude_registry_policy", side_effect=registry_policy),
            patch("defenseclaw.doctor_hooks._default_claude_managed_settings_paths", return_value=()),
        ):
            check = self._validate(
                "claudecode",
                config,
                managed_settings_paths=None,
                managed_enterprise=True,
            )

        self.assertEqual(check.state, "policy-blocked", check.detail)
        self.assertIn("administrator-managed settings source", check.detail)

    def test_claude_managed_enterprise_hklm_merge_keeps_the_file_matrix(self) -> None:
        # GAP-1731: an HKLM policy with managedSourcesBehavior: merge (or only
        # source-control keys) leaves the file-based drop-in in force; a plain
        # HKLM policy still hides it.
        runtime = self._runtime()
        config = self._config("claudecode", f'"{runtime}"', claude_contract="claudecode-hooks-v2")
        document = json.loads(config.read_text(encoding="utf-8"))
        for groups in document["hooks"].values():
            for group in groups:
                for handler in group["hooks"]:
                    handler["args"].append("--enterprise-managed")
        config.write_text(json.dumps(document), encoding="utf-8")
        lock_path = self.data / "hook_contract_lock.json"

        def client(version: str) -> None:
            lock = json.loads(lock_path.read_text(encoding="utf-8"))
            lock["connectors"]["claudecode"]["raw_agent_version"] = f"{version} (Claude Code)"
            lock["connectors"]["claudecode"]["normalized_agent_version"] = version
            lock_path.write_text(json.dumps(lock), encoding="utf-8")

        def check_with(hklm):
            def registry_policy(hive_name: str):
                return hklm if hive_name == "HKEY_LOCAL_MACHINE" else None

            with (
                patch("defenseclaw.doctor_hooks._read_claude_registry_policy", side_effect=registry_policy),
                patch("defenseclaw.doctor_hooks._default_claude_managed_settings_paths", return_value=(str(config),)),
                patch("defenseclaw.doctor_hooks._default_claude_remote_settings_path", return_value=str(self.root / "no-remote.json")),
            ):
                return self._validate("claudecode", config, managed_settings_paths=None, managed_enterprise=True)

        client("2.1.250")
        merged = check_with({"managedSourcesBehavior": "merge", "permissions": {"deny": ["Bash(curl:*)"]}})
        self.assertEqual(merged.state, "healthy", merged.detail)
        self.assertIn("merged with", merged.detail)
        control_only = check_with({"managedSourcesBehavior": "merge"})
        self.assertEqual(control_only.state, "healthy", control_only.detail)
        shadowed = check_with({"permissions": {"deny": ["Bash(curl:*)"]}})
        self.assertEqual(shadowed.state, "policy-blocked", shadowed.detail)
        self.assertIn("no hooks table", shadowed.detail)
        disabled = check_with({"managedSourcesBehavior": "merge", "disableAllHooks": True})
        self.assertEqual(disabled.state, "policy-blocked", disabled.detail)
        # Claude Code below 2.1.242 ignores merge, as the Go audit says; a
        # control-only policy is still skipped on any client.
        client("2.1.219")
        older = check_with({"managedSourcesBehavior": "merge", "permissions": {"deny": ["Bash(curl:*)"]}})
        self.assertEqual(older.state, "policy-blocked", older.detail)
        self.assertIn("ignores managedSourcesBehavior: merge", older.detail)
        self.assertIn("2.1.242", older.detail)
        older_control_only = check_with({"managedSourcesBehavior": "merge"})
        self.assertEqual(older_control_only.state, "healthy", older_control_only.detail)

    def test_codex_requires_complete_trusted_event_matrix(self) -> None:
        runtime = self._runtime()
        config = self._config("codex", f'"{runtime}" hook --connector codex')
        body = config.read_text(encoding="utf-8")
        config.write_text(
            "\n".join(line for line in body.splitlines() if not line.startswith("Stop = ")) + "\n",
            encoding="utf-8",
        )
        check = self._validate("codex", config)
        self.assertEqual(check.state, "missing", check.detail)
        self.assertIn("Stop", check.detail)

        config = self._config("codex", f'"{runtime}" hook --connector codex')
        body = config.read_text(encoding="utf-8")
        config.write_text(body.replace('trusted_hash = "sha256:', 'trusted_hash = "sha256:0', 1), encoding="utf-8")
        check = self._validate("codex", config)
        self.assertEqual(check.state, "stale", check.detail)
        self.assertIn("not trusted", check.detail)

    def test_codex_rejects_non_command_handler(self) -> None:
        runtime = self._runtime()
        config = self._config("codex", f'"{runtime}" hook --connector codex')
        body = config.read_text(encoding="utf-8")
        config.write_text(body.replace('type = "command"', 'type = "http"', 1), encoding="utf-8")
        check = self._validate("codex", config)
        self.assertEqual(check.state, "malformed", check.detail)
        self.assertIn("type", check.detail)

    def test_claude_requires_command_type_and_rejects_async_rewake(self) -> None:
        runtime = self._runtime()
        for key, on_group in (("asyncRewake", False), ("async_rewake", True)):
            with self.subTest(key=key, on_group=on_group):
                config = self._config("claudecode", f'"{runtime}" hook --connector claudecode')
                document = json.loads(config.read_text(encoding="utf-8"))
                group = document["hooks"]["PreToolUse"][0]
                target = group if on_group else group["hooks"][0]
                target[key] = True
                config.write_text(json.dumps(document), encoding="utf-8")
                check = self._validate("claudecode", config)
                self.assertEqual(check.state, "stale", check.detail)
                self.assertIn(key, check.detail)

        config = self._config("claudecode", f'"{runtime}" hook --connector claudecode')
        document = json.loads(config.read_text(encoding="utf-8"))
        document["hooks"]["PreToolUse"][0]["hooks"][0]["type"] = "http"
        config.write_text(json.dumps(document), encoding="utf-8")
        check = self._validate("claudecode", config)
        self.assertEqual(check.state, "malformed", check.detail)

    def test_claude_message_display_must_be_observational_async(self) -> None:
        runtime = self._runtime()
        config = self._config("claudecode", f'"{runtime}" hook --connector claudecode')
        document = json.loads(config.read_text(encoding="utf-8"))
        document["hooks"]["MessageDisplay"][0]["hooks"][0]["async"] = False
        config.write_text(json.dumps(document), encoding="utf-8")
        check = self._validate("claudecode", config)
        self.assertEqual(check.state, "stale", check.detail)
        self.assertIn("MessageDisplay", check.detail)

    def test_codex_managed_only_policy_is_reported_from_exact_source(self) -> None:
        runtime = self._runtime()
        config = self._config("codex", f'"{runtime}" hook --connector codex')
        requirements = self.root / "ProgramData" / "OpenAI" / "Codex" / "requirements.toml"
        requirements.parent.mkdir(parents=True)
        requirements.write_text("allow_managed_hooks_only = true\n", encoding="utf-8")
        self.policy_inspector_mock.return_value = (True, str(requirements))

        check = self._validate("codex", config)

        self.assertEqual(check.state, "policy-blocked", check.detail)
        self.assertIn(str(requirements), check.detail)
        self.assertIn("allow_managed_hooks_only=true", check.detail)

    def test_codex_managed_source_is_automatically_trusted_without_state(self) -> None:
        runtime = self._runtime()
        config = self._config(
            "codex",
            f'"{runtime}" hook --connector codex',
            codex_managed=True,
            codex_contract="codex-hooks-v3",
        )
        self._lock("codex", config, contract="codex-hooks-v3")
        requirements = self.root / "ProgramData" / "OpenAI" / "Codex" / "requirements.toml"
        self.policy_inspector_mock.return_value = (True, str(requirements))

        self.assertNotIn("trusted_hash", config.read_text(encoding="utf-8"))
        check = self._validate("codex", config)

        self.assertEqual(check.state, "healthy", check.detail)
        self.assertIn("source-trusted from managed_config.toml", check.detail)
        self.assertIn(str(requirements), check.detail)

    def test_codex_per_user_managed_layer_registration_is_stale(self) -> None:
        # WIN2-U2-09: current Codex ignores CODEX_HOME\managed_config.toml on
        # Windows, so a per-user install whose hooks still live there (an
        # earlier release) is unprotected and must not be reported healthy.
        runtime = self._runtime()
        config = self._config(
            "codex",
            f'"{runtime}" hook --connector codex',
            codex_managed=True,
            codex_contract="codex-hooks-v3",
        )
        self._lock("codex", config, contract="codex-hooks-v3")
        requirements = self.root / "ProgramData" / "OpenAI" / "Codex" / "requirements.toml"
        self.policy_inspector_mock.return_value = (True, str(requirements))

        check = self._validate("codex", config, codex_per_user=True)

        self.assertFalse(check.healthy)
        self.assertEqual(check.state, "stale", check.detail)
        self.assertIn("managed_config.toml", check.detail)
        self.assertIn("defenseclaw setup codex", check.detail)

    def test_codex_cloud_effective_policy_uses_protected_setup_binary(self) -> None:
        runtime = self._runtime()
        config = self._config("codex", f'"{runtime}" hook --connector codex')
        codex = self.root / "Codex" / "codex.exe"
        codex.parent.mkdir()
        codex.write_bytes(b"MZ")
        source = f"Codex app-server {codex} effective requirements"
        self.policy_inspector_mock.return_value = (True, source)

        check = self._validate("codex", config)

        self.assertEqual(check.state, "policy-blocked", check.detail)
        self.assertIn(source, check.detail)
        self.policy_inspector_mock.assert_called_once_with(str(self.data), str(config))

    def test_missing_registrations_have_only_native_repair_guidance(self) -> None:
        for connector, filename, repair in (
            ("codex", "missing.toml", "setup codex --yes --restart"),
            ("claudecode", "missing.json", "setup claude-code --yes --restart"),
        ):
            with self.subTest(connector=connector):
                check = self._validate(connector, self.root / filename)
                self.assertEqual(check.state, "missing")
                self.assertIn(repair, check.detail)
                self.assertNotRegex(
                    check.detail.lower(),
                    r"\.sh\b|\bchmod\b|\bbash\b|\bwsl\b|\bunset\b|hook script",
                )

    def test_malformed_arguments_are_rejected(self) -> None:
        runtime = self._runtime()
        config = self._config("codex", f'"{runtime}" hook --connector claudecode')
        check = self._validate("codex", config)
        self.assertEqual(check.state, "foreign")

        config = self._config("codex", f'"{runtime}" hook --connector codex --extra')
        check = self._validate("codex", config)
        self.assertEqual(check.state, "malformed")

    def test_stale_gateway_launcher_and_contract_are_distinct(self) -> None:
        legacy = self._runtime("defenseclaw-gateway.exe")
        config = self._config("codex", f'"{legacy}" hook --connector codex')
        check = self._validate("codex", config)
        self.assertEqual(check.state, "stale")
        self.assertIn("obsolete gateway launcher", check.detail)

        current = self._runtime()
        config = self._config("codex", f'"{current}" hook --connector codex')
        (self.data / "hook_contract_lock.json").unlink()
        check = self._validate("codex", config)
        self.assertEqual(check.state, "stale")
        self.assertIn("contract lock is missing", check.detail)

    def test_foreign_same_basename_outside_install_root_is_rejected(self) -> None:
        foreign_dir = self.root / "Other Product"
        foreign_dir.mkdir()
        foreign = foreign_dir / "defenseclaw-hook.exe"
        foreign.write_bytes(b"MZ")
        config = self._config("claudecode", f'"{foreign}" hook --connector claudecode')
        check = self._validate("claudecode", config)
        self.assertEqual(check.state, "foreign")
        self.assertIn("escapes", check.detail)

    def test_reparse_or_symlink_target_is_rejected(self) -> None:
        linked = self._runtime()
        config = self._config("claudecode", f'"{linked}" hook --connector claudecode')
        real_detector = __import__("defenseclaw.doctor_hooks", fromlist=["is_link_or_reparse"]).is_link_or_reparse

        def simulated_reparse(path: str) -> bool:
            return os.path.normcase(os.path.abspath(path)) == os.path.normcase(str(linked)) or real_detector(path)

        with patch("defenseclaw.doctor_hooks.is_link_or_reparse", side_effect=simulated_reparse):
            check = self._validate("claudecode", config)
        self.assertEqual(check.state, "foreign")
        self.assertRegex(check.detail, "symlink|reparse")

    def test_access_denied_is_not_reported_as_missing(self) -> None:
        config = self.root / "denied.toml"
        with patch("defenseclaw.doctor_hooks.os.lstat", side_effect=PermissionError("denied")):
            check = self._validate("codex", config)
        self.assertEqual(check.state, "access-denied")

    def test_target_replacement_race_is_stale_and_has_no_side_effect(self) -> None:
        runtime = self._runtime()
        config = self._config("claudecode", f'"{runtime}" hook --connector claudecode')
        real_lstat = os.lstat
        runtime_stat = os.lstat(runtime)
        changed = SimpleNamespace(
            st_dev=runtime_stat.st_dev,
            st_ino=runtime_stat.st_ino + 1,
            st_size=runtime_stat.st_size,
            st_mtime_ns=runtime_stat.st_mtime_ns,
            st_mode=runtime_stat.st_mode,
        )
        runtime_stats = iter((runtime_stat, changed))

        def race_runtime_lstat(path: str | os.PathLike[str]):
            if os.path.normcase(os.path.abspath(os.fspath(path))) == os.path.normcase(os.path.abspath(str(runtime))):
                return next(runtime_stats)
            return real_lstat(path)

        with (
            patch("defenseclaw.doctor_hooks.is_link_or_reparse", return_value=False),
            patch("defenseclaw.doctor_hooks.os.path.realpath", side_effect=os.path.abspath),
            patch(
                "defenseclaw.doctor_hooks.os.lstat",
                side_effect=race_runtime_lstat,
            ),
        ):
            check = self._validate("claudecode", config)
        self.assertEqual(check.state, "stale")
        self.assertIn("changed during inspection", check.detail)

    def test_doctor_validates_registered_codex_and_claude_commands(self) -> None:
        runtime = self._runtime()
        codex = self._config(
            "codex",
            "set NoDefaultCurrentDirectoryInExePath=1&& defenseclaw-hook.exe hook --connector codex",
        )
        claude = self._config("claudecode", f'"{runtime}" hook --connector claudecode')
        runtime_before = runtime.read_bytes()
        cases = (
            ("codex", _check_codex_hooks, codex),
            ("claudecode", _check_claudecode_hooks, claude),
        )
        for connector, check_hooks, config in cases:
            with self.subTest(config=config.name):
                self._lock(connector, config)
                result = _DoctorResult()
                config_before = config.read_bytes()
                with (
                    patch(
                        "defenseclaw.doctor_hooks._windows_known_folder_path",
                        return_value=str(self.root / "Trusted Program Files"),
                    ),
                    patch("defenseclaw.commands.cmd_doctor.subprocess.run") as run_mock,
                ):
                    check_hooks(
                        self.cfg,
                        result,
                        platform_name="nt",
                        config_path=str(config),
                        install_root=str(self.install),
                        search_path=str(self.install),
                        pathext=".EXE;.CMD",
                    )
                run_mock.assert_not_called()
                self.assertEqual((result.passed, result.failed), (1, 0))
                self.assertEqual(result.to_dict()["checks"], result.checks)
                self.assertIn(str(runtime), result.checks[0]["detail"])
                self.assertNotRegex(result.checks[0]["detail"].lower(), r"\.sh\b|\bbash\b|\bwsl\b")
                self.assertEqual(config.read_bytes(), config_before)
        self.assertEqual(runtime.read_bytes(), runtime_before)

    def test_packaged_doctor_derives_native_install_root_from_verified_state(self) -> None:
        bin_dir = self.install / "bin"
        python_dir = self.install / "runtime" / "python"
        installer_dir = self.install / "installer"
        bin_dir.mkdir()
        python_dir.mkdir(parents=True)
        installer_dir.mkdir()
        python = python_dir / "python.exe"
        python.write_bytes(b"MZembedded-python")
        runtime = bin_dir / "defenseclaw-hook.exe"
        runtime.write_bytes(b"MZfixture")
        config = self._config("codex", f'"{runtime}" hook --connector codex')
        state = {
            "schema_version": 1,
            "install_kind": "native-windows-exe",
            "install_scope": "user",
            "install_root": str(self.install),
            "command_dir": str(bin_dir),
            "runtime": str(python_dir),
            "data_root": str(self.data),
        }
        (installer_dir / "install-state.json").write_text(json.dumps(state), encoding="utf-8")
        result = _DoctorResult()
        with (
            patch("defenseclaw.doctor_hooks.sys.executable", str(python)),
            patch.dict(os.environ, {"DEFENSECLAW_INSTALL_ROOT": str(self.install)}),
            patch("defenseclaw.inventory.agent_discovery._windows_acl_write_error", return_value=None),
        ):
            _check_codex_hooks(
                self.cfg,
                result,
                platform_name="nt",
                config_path=str(config),
                search_path=str(bin_dir),
                pathext=".EXE;.CMD",
            )
        self.assertEqual((result.passed, result.failed), (1, 0), result.checks)
        self.assertIn(str(runtime), result.checks[0]["detail"])

    def test_packaged_install_root_rejects_unbound_environment_or_state(self) -> None:
        python_dir = self.install / "runtime" / "python"
        installer_dir = self.install / "installer"
        python_dir.mkdir(parents=True)
        installer_dir.mkdir()
        python = python_dir / "python.exe"
        python.write_bytes(b"MZembedded-python")
        state = {
            "schema_version": 1,
            "install_kind": "native-windows-exe",
            "install_scope": "user",
            "install_root": str(self.install),
            "command_dir": str(self.install / "bin"),
            "runtime": str(python_dir),
            "data_root": str(self.data),
        }
        state_path = installer_dir / "install-state.json"
        state_path.write_text(json.dumps(state), encoding="utf-8")
        with patch("defenseclaw.inventory.agent_discovery._windows_acl_write_error", return_value=None):
            self.assertIsNone(
                _packaged_windows_install_root(
                    str(self.data),
                    executable=str(python),
                    declared_root=str(self.root / "spoofed-install"),
                )
            )
            state["data_root"] = str(self.root / "other-data")
            state_path.write_text(json.dumps(state), encoding="utf-8")
            self.assertIsNone(
                _packaged_windows_install_root(
                    str(self.data),
                    executable=str(python),
                    declared_root=str(self.install),
                )
            )

    def test_windows_contract_uses_live_codex_and_claude_runtime_in_human_and_json(self) -> None:
        runtime = self._runtime()
        cases = (
            (
                "codex",
                "set NoDefaultCurrentDirectoryInExePath=1&& defenseclaw-hook hook --connector codex",
            ),
            ("claudecode", f'"{runtime}" hook --connector claudecode'),
        )
        for connector, command in cases:
            with self.subTest(connector=connector):
                config = self._config(connector, command)
                result, human = self._contract_check(connector, config)
                check = result.checks[-1]
                serialized = json.dumps(result.to_dict())
                structured = json.loads(serialized)

                self.assertEqual(check["status"], "pass", check)
                self.assertIn(f"runtime_path={runtime}", check["detail"])
                self.assertIn(check["detail"], human)
                self.assertIn(str(runtime), structured["checks"][-1]["detail"])
                self.assertNotRegex(
                    (human + serialized).lower(),
                    r"inspect-tool\.sh|codex-hook\.sh|claude-code-hook\.sh|\bbash\b|\bwsl\b|\bchmod\b",
                )

    def test_windows_contract_reports_actual_invalid_registration(self) -> None:
        managed = self._runtime()
        legacy = self._runtime("defenseclaw-gateway.exe")
        foreign_dir = self.root / "Other Product"
        foreign_dir.mkdir()
        foreign = foreign_dir / "defenseclaw-hook.exe"
        foreign.write_bytes(b"MZforeign")
        cases = (
            ("stale", f'"{legacy}" hook --connector codex', str(legacy)),
            ("foreign", f'"{foreign}" hook --connector codex', str(foreign)),
            ("malformed", f'"{managed}" hook --connector codex --extra', "runtime_command="),
        )
        for expected_state, command, evidence in cases:
            with self.subTest(state=expected_state):
                config = self._config("codex", command)
                result, human = self._contract_check("codex", config)
                detail = result.checks[-1]["detail"]

                self.assertEqual(result.checks[-1]["status"], "fail", detail)
                self.assertIn(f"runtime_state={expected_state}", detail)
                self.assertIn(evidence, detail)
                self.assertIn("setup codex --yes --restart", detail)
                self.assertIn(cmd_doctor._plain_commands(detail), human)
                self.assertNotRegex(
                    detail.lower(),
                    r"inspect-tool\.sh|codex-hook\.sh|claude-code-hook\.sh|\bbash\b|\bwsl\b|\bchmod\b",
                )

    def test_windows_codex_contract_ignores_other_discovered_installation(self) -> None:
        runtime = self._runtime()
        config = self._config("codex", f'"{runtime}" hook --connector codex')
        lock_path = self.data / "hook_contract_lock.json"
        lock = json.loads(lock_path.read_text(encoding="utf-8"))
        entry = lock["connectors"]["codex"]
        entry.update(
            {
                "agent_executable": str(self.install / "codex.exe"),
                "agent_executable_source": "setup-selected",
                "agent_executable_sha256": "a" * 64,
            }
        )
        lock_path.write_text(json.dumps(lock), encoding="utf-8")
        (self.data / "agent_discovery.json").write_text(
            json.dumps({"agents": {"codex": {"version": "codex-cli 99.0.0"}}}),
            encoding="utf-8",
        )
        result = _DoctorResult()

        _check_hook_contract_lock(
            self.cfg,
            "codex",
            result,
            platform_name="nt",
            config_path=str(config),
            install_root=str(self.install),
            search_path=str(self.install),
            pathext=".EXE;.CMD",
        )

        self.assertEqual(result.checks[-1]["status"], "pass", result.checks[-1])
        self.assertNotIn("99.0.0", result.checks[-1]["detail"])
        # GAP-0158: the version is the one setup recorded, and says so.
        self.assertRegex(result.checks[-1]["detail"], r" agent=\S+ \(recorded at setup\) ")

    def test_a_failed_runtime_shows_an_encoded_wrapper_by_its_length(self) -> None:
        # GAP-0158: a policy-blocked Codex row printed the whole 2.5 KB
        # -EncodedCommand and pushed its Next step off the screen.
        command = self._encoded_hook_command(self._runtime())
        encoded = command.rsplit(" ", 1)[1]
        check = WindowsHookCheck(
            "policy-blocked", "selected Codex executable no longer matches protected Setup evidence", command
        )
        text = check.runtime_description
        self.assertNotIn(encoded[:64], text)
        self.assertIn(f"-EncodedCommand <{len(encoded)}-character encoded script>", text)
        self.assertIn("runtime_state=policy-blocked runtime_error=selected Codex executable", text)

    def test_windows_hermes_contract_uses_protected_executable_not_stale_discovery(self) -> None:
        runtime = self._runtime()
        config = self._config("hermes", f'"{runtime}" hook --connector hermes')
        lock_path = self.data / "hook_contract_lock.json"
        lock = json.loads(lock_path.read_text(encoding="utf-8"))
        executable = self.install / "hermes.exe"
        lock["connectors"]["hermes"].update(
            {
                "agent_executable": str(executable),
                "agent_executable_source": "setup-selected",
                "agent_executable_sha256": "a" * 64,
            }
        )
        lock_path.write_text(json.dumps(lock), encoding="utf-8")
        (self.data / "agent_discovery.json").write_text(
            json.dumps({"agents": {"hermes": {"version": "Hermes Agent v99.0.0"}}}),
            encoding="utf-8",
        )
        result = _DoctorResult()

        paths = {
            "platform_name": "nt",
            "config_path": str(config),
            "install_root": str(self.install),
            "search_path": str(self.install),
            "pathext": ".EXE;.CMD",
        }

        # A Hermes host that may be running keeps the pending-reload state;
        # an idle Hermes is healthy (GAP-1298). Without an execution probe
        # that proves the registered hook runs, that state stays a failure.
        with (
            patch.object(cmd_doctor, "_hermes_host_running", return_value=None),
            patch.object(cmd_doctor, "_hermes_windows_execution_probe", side_effect=lambda check: check),
        ):
            _check_hook_contract_lock(self.cfg, "hermes", result, **paths)

        self.assertEqual(result.checks[-1]["status"], "fail", result.checks[-1])
        self.assertIn("pending-reload", result.checks[-1]["detail"])
        self.assertIn("cannot verify which hooks an already running host loaded", result.checks[-1]["detail"])
        self.assertIn("close every Hermes", result.checks[-1]["remediation"])
        self.assertIn(f"agent_executable={executable}", result.checks[-1]["detail"])
        self.assertNotIn("99.0.0", result.checks[-1]["detail"])

        # Once the probe proves the registered hook runs, the running host is
        # a warning that names it (GAP-0586); a failed probe stays a failure.
        class WindowsOS:
            name = "nt"

            def __getattr__(self, key):
                return getattr(os, key)

        host = ("Hermes PID(s) 4300; loaded hooks cannot be verified; live=false", "close Hermes PID 4300")
        outcomes = {}
        for label, answer in (("proven", (0, cmd_doctor._HERMES_EXECUTION_PROBE_RESPONSE)), ("failed", (1, b""))):
            outcomes[label] = _DoctorResult()
            with (
                patch.object(cmd_doctor, "os", WindowsOS()),
                patch.object(cmd_doctor, "_hermes_host_running", return_value=None),
                patch.object(cmd_doctor, "_run_hermes_execution_probe", return_value=answer),
                patch.object(cmd_doctor, "_hermes_running_host_warning", return_value=host),
            ):
                _check_hook_contract_lock(self.cfg, "hermes", outcomes[label], **paths)

        proven = outcomes["proven"].checks[-1]
        self.assertEqual(proven["status"], "warn", proven)
        self.assertIn("pending-reload", proven["detail"])
        self.assertIn("Hermes PID(s) 4300", proven["detail"])
        self.assertIn(f"agent_executable={executable}", proven["detail"])
        self.assertNotIn("99.0.0", proven["detail"])
        self.assertIn("close Hermes PID 4300", proven["remediation"])
        self.assertEqual(outcomes["failed"].checks[-1]["status"], "fail", outcomes["failed"].checks[-1])

    def test_windows_hermes_pending_reload_is_a_passive_warning(self) -> None:
        # --passive does not list processes, so a Hermes that may be idle is
        # unverified there, not a failure; the full doctor decides (GAP-0660).
        runtime = self._runtime()
        config = self._config("hermes", f'"{runtime}" hook --connector hermes')
        result = _DoctorResult(passive=True)
        paths = {
            "config_path": str(config),
            "install_root": str(self.install),
            "search_path": str(self.install),
            "pathext": ".EXE;.CMD",
        }

        # On Windows the execution probe runs first; this registration passes it.
        with (
            patch.object(cmd_doctor, "_hermes_host_running", side_effect=AssertionError("listed processes")),
            patch.object(
                cmd_doctor, "_run_hermes_execution_probe",
                return_value=(0, cmd_doctor._HERMES_EXECUTION_PROBE_RESPONSE),
            ),
        ):
            _check_hook_contract_lock(self.cfg, "hermes", result, platform_name="nt", **paths)
            cmd_doctor._check_windows_native_hooks(self.cfg, "hermes", "Hermes hooks", result, **paths)

        self.assertEqual([row["status"] for row in result.checks], ["warn", "warn"], result.checks)
        self.assertTrue(all("pending-reload" in row["detail"] for row in result.checks), result.checks)

    def test_windows_contract_preserves_access_denied_classification(self) -> None:
        runtime = self._runtime()
        config = self._config("codex", f'"{runtime}" hook --connector codex')
        self._lock(
            "codex",
            config,
            runtime_paths=[str(self.data / "hooks" / "inspect-tool.sh")],
        )
        result = _DoctorResult()
        with patch("defenseclaw.doctor_hooks.os.lstat", side_effect=PermissionError("denied")):
            _check_hook_contract_lock(
                self.cfg,
                "codex",
                result,
                platform_name="nt",
                config_path=str(config),
                install_root=str(self.install),
                search_path=str(self.install),
                pathext=".EXE;.CMD",
            )
        detail = result.checks[-1]["detail"]
        self.assertEqual(result.checks[-1]["status"], "fail")
        self.assertIn("runtime_state=access-denied", detail)
        self.assertIn(str(config), detail)
        self.assertNotIn("inspect-tool.sh", detail)

    @unittest.skipUnless(os.name == "nt", "native Windows disposable-state smoke test")
    def test_native_windows_uses_only_disposable_state(self) -> None:
        runtime = self._runtime()
        cases = (
            (
                "codex",
                "set NoDefaultCurrentDirectoryInExePath=1&& defenseclaw-hook.exe hook --connector codex",
            ),
            ("claudecode", f'"{runtime}" hook --connector claudecode'),
        )
        for connector, command in cases:
            with self.subTest(connector=connector):
                config = self._config(connector, command)
                result, human = self._contract_check(connector, config)
                detail = result.checks[-1]["detail"]

                self.assertEqual(result.passed, 1, result.checks)
                self.assertTrue(str(config).startswith(self.temp.name))
                self.assertIn(f"runtime_path={runtime}", detail)
                self.assertNotIn(".sh", human)

    @unittest.skipUnless(os.name == "nt", "Windows ACL validation")
    def test_native_windows_rejects_untrusted_launcher_acl(self) -> None:
        runtime = self._runtime()
        config = self._config("codex", f'"{runtime}" hook --connector codex')
        with patch(
            "defenseclaw.inventory.agent_discovery._windows_acl_write_error",
            return_value="ACL grants write access to untrusted principal Everyone",
        ):
            check = self._validate("codex", config)
        self.assertEqual(check.state, "foreign")
        self.assertIn("untrusted ownership or ACL", check.detail)


class WindowsHookResolutionTests(unittest.TestCase):
    def test_double_quoted_call_target_preserves_literal_apostrophes(self) -> None:
        self.assertEqual(
            _split_windows(r"""& "C:\Tools\hook''name.ps1" hook"""),
            ["&", r"C:\Tools\hook''name.ps1", "hook"],
        )

    def test_pathext_is_case_insensitive_and_ignores_unsafe_extensions(self) -> None:
        with tempfile.TemporaryDirectory(prefix="doctor-pathext-") as tmp:
            Path(tmp, "defenseclaw-hook.ps1").write_text("untrusted", encoding="utf-8")
            cmd = Path(tmp, "DefenseClaw-Hook.CMD")
            cmd.write_text("rem defenseclaw-managed-hook v6\n", encoding="utf-8")
            resolved = resolve_windows_command(
                "defenseclaw-hook",
                search_path=tmp,
                pathext="PS1;.CMD;.EXE",
            )
        self.assertEqual(os.path.normcase(resolved or ""), os.path.normcase(str(cmd)))


if __name__ == "__main__":
    unittest.main()


def test_codex_session_end_hash_uses_codex_capped_timeout() -> None:
    """Codex hashes SessionEnd with its timeout capped at three seconds."""
    command = r"C:\\Users\\dc\\.defenseclaw\\hooks\\codex-hook.ps1"
    at_cap = _codex_command_hook_hash("session_end", None, {"type": "command", "command": command, "timeout": 3})
    above = _codex_command_hook_hash("session_end", None, {"type": "command", "command": command, "timeout": 60})
    absent = _codex_command_hook_hash("session_end", None, {"type": "command", "command": command})
    one = _codex_command_hook_hash("session_end", None, {"type": "command", "command": command, "timeout": 1})
    assert above == at_cap
    assert absent == one
    uncapped_30 = _codex_command_hook_hash("pre_tool_use", "*", {"type": "command", "command": command, "timeout": 30})
    uncapped_60 = _codex_command_hook_hash("pre_tool_use", "*", {"type": "command", "command": command, "timeout": 60})
    assert uncapped_30 != uncapped_60
