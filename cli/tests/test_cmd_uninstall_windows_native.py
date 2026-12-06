# Copyright 2026 Cisco Systems, Inc. and its affiliates
# SPDX-License-Identifier: Apache-2.0

"""Native Windows reset regression for a runtime located under data home."""

from __future__ import annotations

import json
import ntpath
import os
import re
import shutil
import subprocess
import sys
import tempfile
import textwrap
import time
import unittest
import venv
from pathlib import Path


def _io_path(path: str | Path) -> str:
    absolute = os.path.abspath(os.fspath(path))
    return "\\\\?\\" + absolute if os.name == "nt" else absolute


class DeferredInterpreterRemovalCommandTests(unittest.TestCase):
    def test_after_exit_renames_the_uv_folder_before_removing_it(self) -> None:
        # GAP-1647: rd /s of .uv in place ran for tens of seconds and deleted
        # the uv Python and cache of an install started right afterwards.
        from unittest.mock import patch

        from defenseclaw.commands import windows_uninstall_helper

        uv = r"C:\Users\u\.defenseclaw\.uv"
        with (
            patch.object(windows_uninstall_helper.subprocess, "Popen") as popen,
            patch.object(windows_uninstall_helper.os, "path", ntpath),
        ):
            windows_uninstall_helper._remove_after_exit([uv], [r"C:\Users\u\.defenseclaw"])  # noqa: SLF001

        command = popen.call_args.args[0]
        self.assertNotIn(f'rd /s /q "{uv}" &', command.split("else", 1)[0])
        match = re.search(r'ren "([^"]+)" "(\.uv\.dc-removed-[0-9a-f]{8})"', command)
        self.assertIsNotNone(match, command)
        self.assertEqual(match.group(1), uv)
        tombstone = ntpath.join(ntpath.dirname(uv), match.group(2))
        self.assertLess(command.index("ren "), command.index(f'rd /s /q "{tombstone}"'))
        self.assertLess(command.index(f'rd /s /q "{tombstone}"'), command.index(r'rd "C:\Users\u\.defenseclaw"'))
        # GAP-1728: the data folder rd retries while a deleted file is still held open.
        self.assertIn(
            r'(for /l %i in (1,1,30) do if exist "C:\Users\u\.defenseclaw" (rd "C:\Users\u\.defenseclaw" 2>nul || ',
            command,
        )

    def test_after_exit_retries_the_renamed_folder_while_a_deleted_file_is_held(self) -> None:
        # GAP-2233: one rd /s of .uv.dc-removed-<id> left seven empty folders
        # under its uv cache (a deleted file still held open keeps its parents),
        # and the result said "could not remove ...; remove it by hand".
        from unittest.mock import patch

        from defenseclaw.commands import windows_uninstall_helper

        uv = r"C:\Users\u\.defenseclaw\.uv"
        with (
            patch.object(windows_uninstall_helper.subprocess, "Popen") as popen,
            patch.object(windows_uninstall_helper.os, "path", ntpath),
        ):
            windows_uninstall_helper._remove_after_exit([uv], [])  # noqa: SLF001

        command = popen.call_args.args[0]
        tombstone = ntpath.join(ntpath.dirname(uv), re.search(r'"(\.uv\.dc-removed-[0-9a-f]{8})"', command).group(1))
        tries = windows_uninstall_helper._TREE_RD_TRIES  # noqa: SLF001
        self.assertGreater(tries, 1)
        self.assertIn(
            f'(for /l %i in (1,1,{tries}) do if exist "{tombstone}" (rd /s /q "{tombstone}" 2>nul & '
            f'if exist "{tombstone}" ping -n 3 127.0.0.1 >nul))',
            command,
        )
        # The rename is retried as long as the folder is held, too.
        self.assertIn(
            f'(for /l %i in (1,1,{tries}) do if not exist "{tombstone}" if exist "{uv}" '
            f'(ren "{uv}" "{ntpath.basename(tombstone)}" 2>nul || ping -n 3 127.0.0.1 >nul))',
            command,
        )
        # The folder itself (the rename failed) is still removed only once.
        self.assertIn(f'else (rd /s /q "{uv}"))', command)
        self.assertNotIn(f'if exist "{uv}" (rd /s /q "{uv}"', command)

    @unittest.skipUnless(sys.platform == "win32", "runs cmd.exe")
    def test_after_exit_command_waits_out_a_held_folder_on_windows(self) -> None:
        # GAP-2233 on Windows: a folder deep in the uv cache held open without
        # delete sharing (as a scanner or a process's current folder holds it)
        # blocks the rename and rd until it is closed.
        import ctypes
        import threading
        from ctypes import wintypes
        from unittest.mock import patch

        from defenseclaw.commands import windows_uninstall_helper

        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.CreateFileW.restype = wintypes.HANDLE
        kernel32.CreateFileW.argtypes = [
            wintypes.LPCWSTR,
            wintypes.DWORD,
            wintypes.DWORD,
            wintypes.LPVOID,
            wintypes.DWORD,
            wintypes.DWORD,
            wintypes.HANDLE,
        ]
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = Path(tmp) / "data"
            uv = data_dir / ".uv"
            deep = uv / "cache" / "archive-v0" / "x" / "litellm" / "llms" / "openai" / "responses"
            deep.mkdir(parents=True)
            (deep / "transformation.py").write_bytes(b"x")
            status = Path(tmp) / "result.json"
            # FILE_LIST_DIRECTORY, FILE_SHARE_READ|WRITE (no delete), OPEN_EXISTING, BACKUP_SEMANTICS
            handle = kernel32.CreateFileW(str(deep), 0x1, 0x3, None, 3, 0x02000000, None)
            self.assertNotEqual(handle, wintypes.HANDLE(-1).value)
            closer = threading.Timer(12.0, kernel32.CloseHandle, args=(handle,))
            closer.start()
            try:
                with patch.object(windows_uninstall_helper.subprocess, "Popen") as popen:
                    windows_uninstall_helper._remove_after_exit(  # noqa: SLF001
                        [str(uv)], [str(data_dir)], status_path=str(status), gone=[str(data_dir)]
                    )
                subprocess.run(popen.call_args.args[0], timeout=180, check=False)
            finally:
                closer.join()
            self.assertFalse(data_dir.exists(), list(Path(tmp).rglob("*")))
            self.assertEqual(json.loads(status.read_text(encoding="utf-8")), {"status": "succeeded"})

    def test_after_exit_writes_the_result_after_the_removal(self) -> None:
        # GAP-1960: the result file said succeeded before cmd.exe removed .uv
        # and the data folder, so it could not report that step.
        from unittest.mock import patch

        from defenseclaw.commands import windows_uninstall_helper

        uv = r"C:\Users\u\.defenseclaw\.uv"
        data_dir = r"C:\Users\u\.defenseclaw"
        status = r"C:\Users\u\AppData\Local\Temp\defenseclaw-uninstall-result-ab.json"
        with (
            patch.object(windows_uninstall_helper.subprocess, "Popen") as popen,
            patch.object(windows_uninstall_helper.os, "path", ntpath),
        ):
            writes = windows_uninstall_helper._remove_after_exit(  # noqa: SLF001
                [uv], [data_dir], status_path=status, gone=[data_dir]
            )

        self.assertTrue(writes)
        command = popen.call_args.args[0]
        result = command.index(f'(if exist "{uv}" (echo {{"status": "failed"')
        self.assertLess(command.index(f'(for /l %i in (1,1,30) do if exist "{data_dir}"'), result)
        self.assertIn("could not remove C:\\\\Users\\\\u\\\\.defenseclaw\\\\.uv; ", command)
        self.assertTrue(command.endswith(f'(echo {{"status": "succeeded"}}>"{status}")' + ")" * 3 + '"'), command)
        # A path cmd.exe would misparse keeps the result Python wrote.
        with patch.object(windows_uninstall_helper.subprocess, "Popen"):
            self.assertFalse(
                windows_uninstall_helper._remove_after_exit([uv], [], status_path=r"C:\T&x\r.json")  # noqa: SLF001
            )

    def test_after_exit_result_says_superseded_when_a_new_install_owns_the_data_folder(self) -> None:
        # GAP-2149: a release installer wrote into the data folder while the
        # cleanup ran, and the result told the user to remove it by hand.
        from unittest.mock import patch

        from defenseclaw.commands import windows_uninstall_helper

        uv = r"C:\Users\u\.defenseclaw\.uv"
        data_dir = r"C:\Users\u\.defenseclaw"
        status = r"C:\Users\u\AppData\Local\Temp\defenseclaw-uninstall-result-ab.json"
        with (
            patch.object(windows_uninstall_helper.subprocess, "Popen") as popen,
            patch.object(windows_uninstall_helper.os, "path", ntpath),
        ):
            windows_uninstall_helper._remove_after_exit(  # noqa: SLF001
                [uv], [data_dir], status_path=status, gone=[data_dir], data_dir=data_dir
            )

        command = popen.call_args.args[0]
        result = command[command.index(f'(if exist "{data_dir}\\.install.lock"') :]
        for name in (".install.lock", "installer", ".venv"):
            self.assertIn(f'(if exist "{data_dir}\\{name}" (echo {{"status": "superseded"', result)
        self.assertLess(result.index('"superseded"'), result.index('"failed"'))
        self.assertIn("nothing needs to be removed by hand", result)
        self.assertLess(command.index(f'(for /l %i in (1,1,30) do if exist "{data_dir}"'), command.index(result))

    @unittest.skipUnless(sys.platform == "win32", "runs cmd.exe")
    def test_after_exit_command_removes_the_folder_on_windows(self) -> None:
        from unittest.mock import patch

        from defenseclaw.commands import windows_uninstall_helper

        with tempfile.TemporaryDirectory() as tmp:
            data_dir = Path(tmp) / "data"
            uv = data_dir / ".uv"
            (uv / "python").mkdir(parents=True)
            (uv / "python" / "python.exe").write_bytes(b"MZ")
            status = Path(tmp) / "result.json"
            with patch.object(windows_uninstall_helper.subprocess, "Popen") as popen:
                windows_uninstall_helper._remove_after_exit(  # noqa: SLF001
                    [str(uv)], [str(data_dir)], status_path=str(status), gone=[str(data_dir)]
                )
            subprocess.run(popen.call_args.args[0], timeout=60, check=False)
            self.assertFalse(data_dir.exists(), list(Path(tmp).rglob("*")))
            self.assertEqual(json.loads(status.read_text(encoding="utf-8")), {"status": "succeeded"})


class DeferredHelperResultFileTests(unittest.TestCase):
    """The deferred helper's result file, run through main() with the Win32 calls stubbed."""

    def _run(
        self,
        tmp: Path,
        *,
        held: Path | None = None,
        on_wait=None,
        before_rmdir=None,
        on_sleep=None,
        venv_first: bool = False,
        after_remove=None,
        rename_held_refused: bool = True,
        name_order: bool = False,
        before_tree=None,
    ) -> dict:
        """Run main(). before_rmdir(path) runs before every rmdir, on_sleep() at every pause,
        after_remove(path) after every file or folder the helper removed.

        venv_first lists .venv first in every folder scan, so the removal
        order is the helper's own, not the file system's; name_order lists
        every folder in name order, as NTFS does. held is a file another
        program holds open: its removal fails, and so does (as on Windows,
        with rename_held_refused) the rename of a folder that holds it.
        """
        from unittest.mock import MagicMock, patch

        from defenseclaw.commands import windows_uninstall_helper as helper

        install_root = tmp / "bin"
        data_dir = tmp / "data"
        managed_venv = data_dir / ".venv"
        (managed_venv / "Scripts").mkdir(parents=True)
        (managed_venv / "Scripts" / "defenseclaw.exe").write_bytes(b"MZ")
        install_root.mkdir()
        shim = install_root / "defenseclaw.cmd"
        # newline="": the exact CRLF bytes install.ps1 writes. Text mode on
        # Windows would turn each \r\n into \r\r\n, which is not the shim.
        shim.write_text(
            f'@echo off\r\n"{managed_venv / "Scripts" / "defenseclaw.exe"}" %*\r\n', encoding="utf-8", newline=""
        )
        (data_dir / ".env").write_text("KEY=x", encoding="utf-8")
        (data_dir / "config.yaml").write_text("{}", encoding="utf-8")
        temp = tmp / "temp"
        temp.mkdir()
        (temp / "defenseclaw-uninstall-result-old.json").write_text('{"status": "succeeded"}', encoding="utf-8")
        status_path = temp / "defenseclaw-uninstall-result-new.json"
        helper_dir = tmp / "helper"
        helper_dir.mkdir()
        (helper_dir / "helper.py").write_text("", encoding="utf-8")
        manifest = helper_dir / "plan.json"
        manifest.write_text(
            json.dumps(
                {
                    "parent_pid": 1,
                    "parent_executable": sys.executable,
                    "install_root": str(install_root),
                    "data_dir": str(data_dir),
                    "managed_venv": str(managed_venv),
                    "protected_paths": [],
                    "binary_targets": [str(shim)],
                    "remove_data_dir": True,
                    "remove_empty_install_root": True,
                    "interpreter_dirs": [],
                    "ready_path": str(helper_dir / "ready.json"),
                    "status_path": str(status_path),
                }
            ),
            encoding="utf-8",
        )
        real_unlink = os.unlink

        def logical(path):
            raw = os.fspath(path)
            if raw.startswith("\\\\?\\UNC\\"):
                raw = "\\\\" + raw[8:]
            elif raw.startswith("\\\\?\\"):
                raw = raw[4:]
            return Path(raw)

        # Where the held file is now: a rename of a folder that holds it moves it.
        held_at = [held]

        def unlink(path, *args, **kwargs):
            if held_at[0] is not None and logical(path) == held_at[0]:
                raise PermissionError(13, "The process cannot access the file", str(path))
            real_unlink(path, *args, **kwargs)
            if after_remove is not None:
                after_remove(logical(path))

        real_rename = os.rename

        def rename(src, dst, *args, **kwargs):
            inside = held_at[0] is not None and held_at[0].is_relative_to(logical(src))
            if inside and rename_held_refused:
                raise PermissionError(13, "Access is denied", str(src))
            real_rename(src, dst, *args, **kwargs)
            if inside:
                held_at[0] = logical(dst) / held_at[0].relative_to(logical(src))

        real_rmdir = os.rmdir

        def rmdir(path, *args, **kwargs):
            if before_rmdir is not None:
                before_rmdir(logical(path))
            real_rmdir(path, *args, **kwargs)
            if after_remove is not None:
                after_remove(logical(path))

        real_scandir = os.scandir

        class _Listed:
            def __init__(self, entries):
                self.entries = entries

            def __enter__(self):
                return self.entries

            def __exit__(self, *_exc):
                return False

        def scandir(path):
            with real_scandir(path) as entries:
                listed = list(entries)
            if name_order:
                listed.sort(key=lambda entry: entry.name.upper())
            return _Listed(sorted(listed, key=lambda entry: entry.name != ".venv") if venv_first else listed)

        real_remove_tree = helper._remove_tree  # noqa: SLF001
        tree_started = [False]

        def remove_tree(path, **kwargs):
            if before_tree is not None and not tree_started[0]:
                tree_started[0] = True
                before_tree(Path(path))
            return real_remove_tree(path, **kwargs)

        kernel32 = MagicMock()
        kernel32.WaitForSingleObject.side_effect = lambda *_args: (on_wait(status_path) if on_wait else None) or 0
        with (
            patch.object(helper.sys, "platform", "win32"),
            patch.object(helper.sys, "argv", ["helper.py", str(manifest)]),
            patch.object(helper, "__file__", str(helper_dir / "helper.py")),
            patch.object(helper, "_open_parent", return_value=0),
            patch.object(helper, "_open_launchers", return_value=[]),
            patch.object(helper, "_kernel32", return_value=kernel32),
            patch.object(helper.time, "sleep", side_effect=lambda *_: on_sleep() if on_sleep else None),
            patch.object(helper.os, "unlink", side_effect=unlink),
            patch.object(helper.os, "rmdir", side_effect=rmdir),
            patch.object(helper.os, "rename", side_effect=rename),
            patch.object(helper.os, "scandir", side_effect=scandir),
            patch.object(helper, "_remove_tree", side_effect=remove_tree),
        ):
            helper.main()
        return json.loads(status_path.read_text(encoding="utf-8"))

    @staticmethod
    def _late_writer(data_dir: Path, writes: int | None = None):
        """An open agent session's failing hook: it logs into the data folder just before its rmdir."""
        count: list[None] = []

        def before_rmdir(path: Path) -> None:
            if path == data_dir and (writes is None or len(count) < writes):
                count.append(None)
                (data_dir / "logs").mkdir(exist_ok=True)
                (data_dir / "logs" / "hook-failures.jsonl").write_text("{}\n", encoding="utf-8")

        return before_rmdir, count

    def test_late_write_after_the_venv_went_removes_the_launchers_and_names_the_step(self) -> None:
        # GAP-2574: the retries ran out after .venv was gone; the launchers
        # stayed, pointing into the removed venv, and the result said to run
        # that same launcher again.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            data_dir = root / "data"
            before_rmdir, writes = self._late_writer(data_dir)
            result = self._run(root, before_rmdir=before_rmdir)
            shim_kept = (root / "bin" / "defenseclaw.cmd").exists()
            left = sorted(path.name for path in data_dir.iterdir())
        self.assertEqual(result["status"], "failed")
        detail = result["detail"]
        self.assertIn("is not empty: a program is still writing in it. Close that program, then remove", detail)
        self.assertIn(f'remove the folder: in Command Prompt, run rd /s /q "{os.path.normcase(data_dir)}".', detail)
        self.assertIn("The rest of DefenseClaw is removed, its launchers included.", detail)
        self.assertNotIn("uninstall --all", detail)
        self.assertIn("Still there: logs.", detail)
        self.assertFalse(shim_kept)
        self.assertEqual(left, ["logs"])
        self.assertGreater(len(writes), 1, "the late write is retried")

    def test_late_write_that_stops_is_retried_and_the_folder_goes(self) -> None:
        # The first try took the ownership markers with it; later tries must
        # still remove the folder once the session stops writing.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            data_dir = root / "data"
            before_rmdir, writes = self._late_writer(data_dir, writes=3)
            result = self._run(root, before_rmdir=before_rmdir)
            gone = [not data_dir.exists(), not (root / "bin" / "defenseclaw.cmd").exists()]
        self.assertEqual(result, {"status": "succeeded"})
        self.assertEqual(gone, [True, True])
        self.assertEqual(len(writes), 3)

    def test_folder_replaced_between_tries_stops_and_removes_nothing_more(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            data_dir = root / "data"
            before_rmdir, writes = self._late_writer(data_dir, writes=1)
            swapped: list[None] = []

            def swap_after_the_first_try() -> None:
                if writes and not swapped:
                    swapped.append(None)
                    os.rename(data_dir, root / "data-moved")
                    data_dir.mkdir()
                    (data_dir / "config.yaml").write_text("other", encoding="utf-8")
                    (data_dir / "keep.txt").write_text("keep", encoding="utf-8")

            result = self._run(root, before_rmdir=before_rmdir, on_sleep=swap_after_the_first_try)
            kept = sorted(path.name for path in data_dir.iterdir())
            shim_kept = (root / "bin" / "defenseclaw.cmd").exists()
        self.assertEqual(swapped, [None])
        self.assertEqual(result["status"], "failed")
        self.assertIn("was replaced while it was being removed: stopped", result["detail"])
        self.assertEqual(kept, ["config.yaml", "keep.txt"])
        self.assertTrue(shim_kept)

    def test_new_install_that_recreates_the_folder_between_tries_is_superseded(self) -> None:
        # A new install moved the old folder away and made its own between two
        # tries: that folder (another file id) is the new install's, and the
        # result says so instead of "replaced ... stopped".
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            data_dir = root / "data"
            before_rmdir, writes = self._late_writer(data_dir, writes=1)
            reinstalled: list[None] = []

            def reinstall_after_the_first_try() -> None:
                if writes and not reinstalled:
                    reinstalled.append(None)
                    os.rename(data_dir, root / "data-old")
                    (data_dir / ".venv").mkdir(parents=True)
                    (data_dir / ".install.lock").write_text("lock", encoding="utf-8")

            result = self._run(root, before_rmdir=before_rmdir, on_sleep=reinstall_after_the_first_try)
            kept = sorted(path.name for path in data_dir.iterdir())
            shim_kept = (root / "bin" / "defenseclaw.cmd").exists()
        self.assertEqual(reinstalled, [None])
        self.assertEqual(result["status"], "superseded")
        self.assertIn("nothing needs to be removed by hand", result["detail"])
        self.assertEqual(kept, [".install.lock", ".venv"])
        self.assertTrue(shim_kept)

    @staticmethod
    def _link_folder(target: Path, link: Path) -> None:
        """A link at link to the folder target: a junction on Windows (no privilege needed), else a symlink.

        os.name, not sys.platform: _run patches sys.platform to win32.
        """
        if os.name == "nt":
            import _winapi

            _winapi.CreateJunction(str(target), str(link))
        else:
            os.symlink(target, link, target_is_directory=True)

    def _swap_test(self, swap_after) -> None:
        """The data folder is moved away and a link to another folder put at its path.

        That happens right after the helper removed the first path for which
        swap_after(path, data_dir) is true.
        """
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            data_dir = root / "data"
            victim = root / "victim"
            for folder in (data_dir, victim):
                (folder / "logs").mkdir(parents=True)
                (folder / "logs" / "a.jsonl").write_text("a", encoding="utf-8")
                (folder / "logs" / "b.jsonl").write_text("b", encoding="utf-8")
            (victim / "config.yaml").write_text("victim", encoding="utf-8")
            (victim / "policies").mkdir()
            (victim / "policies" / "default.yaml").write_text("victim", encoding="utf-8")
            swapped: list[None] = []

            def after_remove(path: Path) -> None:
                if not swapped and swap_after(path, data_dir):
                    swapped.append(None)
                    os.rename(data_dir, root / "data-moved")
                    self._link_folder(victim, data_dir)

            result = self._run(root, after_remove=after_remove)
            victim_left = sorted(path.relative_to(victim).as_posix() for path in victim.rglob("*"))
            shim_kept = (root / "bin" / "defenseclaw.cmd").exists()
        self.assertEqual(swapped, [None])
        self.assertEqual(
            victim_left, ["config.yaml", "logs", "logs/a.jsonl", "logs/b.jsonl", "policies", "policies/default.yaml"]
        )
        self.assertEqual(result["status"], "failed")
        self.assertIn("was replaced while it was being removed: stopped", result["detail"])
        self.assertTrue(shim_kept)

    def test_folder_swapped_for_a_link_between_two_entries_removes_nothing_through_it(self) -> None:
        # GAP-2621: one identity check per try, then every entry removed by
        # its path: the link's target lost config.yaml, policies and more.
        self._swap_test(lambda path, data_dir: path == data_dir / "logs")

    def test_folder_swapped_for_a_link_inside_an_entry_removes_nothing_through_it(self) -> None:
        # The check runs before every entry of every folder of the walk: after
        # the first file of logs went, the other one is not removed through
        # the link.
        self._swap_test(lambda path, data_dir: path.parent == data_dir / "logs")

    def test_entry_another_program_removed_after_the_scan_does_not_end_the_removal(self) -> None:
        # A file that went between the scan and its removal (a log the open
        # session rotated away) raised FileNotFoundError, which the retry
        # loop reads as "the folder is gone": the cleanup said succeeded and
        # left config.yaml, .env and the venv.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            logs = root / "data" / "logs"
            logs.mkdir(parents=True)
            (logs / "a.jsonl").write_text("a", encoding="utf-8")
            (logs / "b.jsonl").write_text("b", encoding="utf-8")
            taken: list[str] = []

            def take_the_other_log(path: Path) -> None:
                if not taken and path.parent == logs:
                    other = next(logs.iterdir())
                    taken.append(other.name)
                    other.unlink()

            result = self._run(root, after_remove=take_the_other_log)
            data_left = (root / "data").exists()
        self.assertEqual(len(taken), 1)
        self.assertFalse(data_left)
        self.assertEqual(result, {"status": "succeeded"})

    @staticmethod
    def _venv_with_packages(root: Path) -> tuple[Path, Path]:
        """Packages in .venv\\Lib before and after a held native module, in name order."""
        site = root / "data" / ".venv" / "Lib" / "site-packages"
        for package in ("click", "pydantic_core", "yaml"):
            (site / package).mkdir(parents=True)
            (site / package / "__init__.py").write_text("x", encoding="utf-8")
        held = site / "pydantic_core" / "_core.pyd"
        held.write_bytes(b"MZ")
        return site, held

    @unittest.skipUnless(os.name == "nt", "Windows path-length behavior")
    def test_venv_deepest_file_removes_with_long_paths_disabled(self) -> None:
        import winreg

        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Control\FileSystem") as key:
            self.assertEqual(winreg.QueryValueEx(key, "LongPathsEnabled")[0], 0)
        for length in (235, 250, 265):
            with self.subTest(deepest_file_length=length):
                root = Path(tempfile.mkdtemp(prefix="dc-uninstall-length-"))
                try:
                    site = root / "data" / ".venv" / "Lib" / "site-packages"
                    folder = site / ("n" * 80)
                    os.makedirs(_io_path(folder))
                    leaf = folder / ("f" * (length - len(str(folder)) - 1))
                    with open(_io_path(leaf), "wb") as stream:
                        stream.write(b"x")
                    self.assertEqual(len(str(leaf)), length)
                    result = self._run(root)
                    self.assertEqual(result, {"status": "succeeded"})
                    self.assertFalse((root / "data").exists())
                finally:
                    shutil.rmtree(_io_path(root))

    def test_venv_tombstone_stays_short_and_retries_a_collision(self) -> None:
        from unittest.mock import patch

        from defenseclaw.commands import windows_uninstall_helper as helper

        with tempfile.TemporaryDirectory() as tmp:
            venv_dir = Path(tmp) / ".venv"
            venv_dir.mkdir()
            (Path(tmp) / ".vabc").mkdir()
            with patch.object(helper.os, "urandom", side_effect=[bytes.fromhex("abc0"), bytes.fromhex("def0")]):
                renamed = helper._set_venv_aside(str(venv_dir))  # noqa: SLF001
            self.assertEqual(Path(renamed).name, ".vdef")
            self.assertTrue(Path(renamed).is_dir())
            self.assertFalse(venv_dir.exists())

    def test_venv_rename_access_denied_is_reported_as_denied(self) -> None:
        from unittest.mock import patch

        from defenseclaw.commands import windows_uninstall_helper as helper

        with tempfile.TemporaryDirectory() as tmp:
            venv_dir = Path(tmp) / ".venv"
            venv_dir.mkdir()
            denied = PermissionError(13, "access denied", str(venv_dir))
            denied.winerror = 5
            with patch.object(helper.os, "rename", side_effect=denied):
                with self.assertRaises(PermissionError) as raised:
                    helper._set_venv_aside(str(venv_dir))  # noqa: SLF001
            with patch.object(helper, "_delete_denied", return_value=True):
                reason, _remedy = helper._held_reason(raised.exception)  # noqa: SLF001
            self.assertEqual(reason, "cannot be removed by your account (Windows denied access)")

    def test_file_not_found_for_an_entry_still_present_is_not_ignored(self) -> None:
        from unittest.mock import patch

        from defenseclaw.commands import windows_uninstall_helper as helper

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "data"
            root.mkdir()
            entry = root / "present"
            entry.write_bytes(b"x")
            real_unlink = os.unlink

            def refuse(path, *args, **kwargs):
                if os.fspath(path) == _io_path(entry):
                    raise FileNotFoundError(2, "path not found", str(path))
                return real_unlink(path, *args, **kwargs)

            with patch.object(helper.os, "unlink", side_effect=refuse):
                with self.assertRaises(FileNotFoundError):
                    helper._remove_tree(str(root))  # noqa: SLF001
            self.assertTrue(entry.exists())

    def test_folder_replaced_after_its_last_entry_is_not_removed(self) -> None:
        from unittest.mock import patch

        from defenseclaw.commands import windows_uninstall_helper as helper

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "data"
            root.mkdir()
            (root / "old").write_bytes(b"x")
            moved = Path(tmp) / "moved"
            real_unlink = os.unlink

            def remove_then_replace(path, *args, **kwargs):
                real_unlink(path, *args, **kwargs)
                if Path(path).name == "old":
                    os.rename(root, moved)
                    root.mkdir()
                    (root / "new").write_bytes(b"x")

            with patch.object(helper.os, "unlink", side_effect=remove_then_replace):
                with self.assertRaises(helper._DataFolderReplacedError):  # noqa: SLF001
                    helper._remove_tree(str(root))  # noqa: SLF001
            self.assertTrue((root / "new").is_file())

    def test_folder_replaced_after_first_stat_is_not_scanned(self) -> None:
        from unittest.mock import patch

        from defenseclaw.commands import windows_uninstall_helper as helper

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "data"
            root.mkdir()
            moved = Path(tmp) / "moved"
            real_lstat = os.lstat
            real_scandir = os.scandir
            first = [True]

            def stat_then_replace(path, *args, **kwargs):
                info = real_lstat(path, *args, **kwargs)
                if first[0] and os.fspath(path) == _io_path(root):
                    first[0] = False
                    os.rename(root, moved)
                    root.mkdir()
                return info

            with (
                patch.object(helper.os, "lstat", side_effect=stat_then_replace),
                patch.object(helper.os, "scandir", wraps=real_scandir) as scanned,
            ):
                with self.assertRaises(helper._DataFolderReplacedError):  # noqa: SLF001
                    helper._remove_tree(str(root))  # noqa: SLF001
            scanned.assert_not_called()

    def test_initial_data_identity_is_passed_into_the_walk(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            data_dir = root / "data"
            moved = root / "moved"

            def replace_before_walk(path: Path) -> None:
                self.assertEqual(path, data_dir)
                os.rename(data_dir, moved)
                data_dir.mkdir()
                (data_dir / "config.yaml").write_text("new install", encoding="utf-8")

            result = self._run(root, before_tree=replace_before_walk)
            replacement_kept = (data_dir / "config.yaml").is_file()
            original_kept = (moved / ".venv" / "Scripts" / "defenseclaw.exe").is_file()
        self.assertEqual(result["status"], "failed")
        self.assertTrue(replacement_kept)
        self.assertTrue(original_kept)

    def test_held_file_in_the_venv_keeps_it_whole_and_the_rerun_step_true(self) -> None:
        # GAP-2624: the walk removed click and stopped at the held module; the
        # launchers stayed and the result said to run the uninstall again
        # through a venv with packages missing.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            site, held = self._venv_with_packages(root)
            result = self._run(root, held=held, name_order=True)
            packages = sorted(path.name for path in site.iterdir())
            venv_cli = (root / "data" / ".venv" / "Scripts" / "defenseclaw.exe").exists()
            shim_kept = (root / "bin" / "defenseclaw.cmd").exists()
        self.assertEqual(result["status"], "failed")
        self.assertEqual(packages, ["click", "pydantic_core", "yaml"])
        self.assertTrue(venv_cli)
        self.assertTrue(shim_kept)
        detail = result["detail"]
        self.assertIn(".venv is in use by another program. Close that program, then run & ", detail)
        self.assertIn("uninstall --all --binaries --yes again in PowerShell", detail)

    def test_held_file_in_the_venv_after_its_rename_removes_the_launchers(self) -> None:
        # Where the rename goes through and the held file stops the removal of
        # the renamed venv, the venv is gone as a whole: the launchers go and
        # the step is to remove the folder.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _site, held = self._venv_with_packages(root)
            data_dir = root / "data"
            result = self._run(root, held=held, name_order=True, rename_held_refused=False)
            left = sorted(path.name for path in data_dir.iterdir())
            shim_kept = (root / "bin" / "defenseclaw.cmd").exists()
        self.assertEqual(result["status"], "failed")
        self.assertEqual(len(left), 1)
        self.assertRegex(left[0], r"^\.v[0-9a-f]{3}$")
        self.assertFalse(shim_kept)
        detail = result["detail"]
        self.assertIn(f'remove the folder: in Command Prompt, run rd /s /q "{os.path.normcase(data_dir)}".', detail)
        self.assertNotIn("uninstall --all", detail)

    @unittest.skipUnless(os.name == "nt", "a file held by a real Windows handle")
    def test_venv_with_a_file_held_open_stays_whole_on_windows(self) -> None:
        # Windows refuses the rename of a folder holding a file another
        # program has open (access denied): the venv stays whole.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            site, held = self._venv_with_packages(root)
            with open(held, "rb"):
                result = self._run(root)
            packages = sorted(path.name for path in site.iterdir())
            shim_kept = (root / "bin" / "defenseclaw.cmd").exists()
        self.assertEqual(result["status"], "failed")
        self.assertEqual(packages, ["click", "pydantic_core", "yaml"])
        self.assertTrue(shim_kept)
        self.assertIn(".venv is in use by another program. Close that program, then run & ", result["detail"])

    @unittest.skipUnless(os.name == "nt", "a module loaded by a real Windows process")
    def test_venv_with_a_loaded_module_goes_whole_and_the_launchers_with_it_on_windows(self) -> None:
        # Windows renames a folder holding a loaded module, then refuses to
        # delete the module: the renamed venv is gone as a whole, so the
        # launchers go and the step is to remove the folder.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _site, held = self._venv_with_packages(root)
            held.unlink()
            shutil.copy(os.path.join(sys.base_prefix, "DLLs", "select.pyd"), held)
            loader = subprocess.Popen(
                [
                    sys.executable,
                    "-c",
                    "import ctypes, sys; ctypes.WinDLL(sys.argv[1]); print(1, flush=True); sys.stdin.read()",
                    str(held),
                ],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                text=True,
            )
            try:
                self.assertEqual(loader.stdout.readline().strip(), "1")
                result = self._run(root)
                left = sorted(path.name for path in (root / "data").iterdir())
                shim_kept = (root / "bin" / "defenseclaw.cmd").exists()
            finally:
                loader.stdin.close()
                loader.wait(timeout=30)
        self.assertEqual(result["status"], "failed")
        self.assertEqual(len(left), 1)
        self.assertRegex(left[0], r"^\.v[0-9a-f]{3}$")
        self.assertFalse(shim_kept)
        self.assertIn(
            "_core.pyd is in use by another program. Close that program, then remove the folder", result["detail"]
        )
        self.assertNotIn("uninstall --all", result["detail"])

    def test_failed_marker_keeps_the_venv_so_the_launchers_still_run(self) -> None:
        # .venv goes last: a marker that cannot go leaves the CLI the
        # launchers run, so the printed rerun step works.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            held = root / "data" / "config.yaml"
            result = self._run(root, held=held, venv_first=True)
            venv_cli = (root / "data" / ".venv" / "Scripts" / "defenseclaw.exe").exists()
            shim_kept = (root / "bin" / "defenseclaw.cmd").exists()
        self.assertEqual(result["status"], "failed")
        self.assertIn("uninstall --all --binaries --yes again in PowerShell", result["detail"])
        self.assertTrue(venv_cli)
        self.assertTrue(shim_kept)

    def test_result_file_exists_before_the_cli_prints_it(self) -> None:
        # GAP-2054: the file the CLI names appeared only 25-35 s after it
        # exited, and until then only the previous run's result was in TEMP.
        seen: list[tuple[dict, list[str]]] = []

        def on_wait(status_path: Path) -> None:
            if not seen:
                files = sorted(path.name for path in status_path.parent.iterdir())
                seen.append((json.loads(status_path.read_text(encoding="utf-8")), files))

        with tempfile.TemporaryDirectory() as tmp:
            result = self._run(Path(tmp), on_wait=on_wait)
        self.assertEqual(seen[0][0]["status"], "scheduled")
        self.assertEqual(seen[0][1], ["defenseclaw-uninstall-result-new.json"])
        self.assertEqual(result, {"status": "succeeded"})

    def test_held_file_keeps_the_launchers_and_names_the_next_step(self) -> None:
        # GAP-2055: the result gave only the WinError, the launchers were
        # already gone, and it did not say .env (API keys) was left.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            held = root / "data" / "hold.txt"
            held.parent.mkdir()
            held.write_text("x", encoding="utf-8")
            result = self._run(root, held=held)
            shim_kept = (root / "bin" / "defenseclaw.cmd").exists()
        self.assertEqual(result["status"], "failed")
        detail = result["detail"]
        self.assertIn(f"{os.path.normcase(held)} is in use by another program. Close that program, then run ", detail)
        # GAP-2082: pasted into PowerShell the bare quoted path was a ParserError.
        self.assertIn(
            f'run & "{root / "bin" / "defenseclaw.cmd"}" uninstall --all --binaries --yes again in PowerShell '
            "(in Command Prompt, leave out the &)",
            detail,
        )
        self.assertIn(".env (holds API keys)", detail)
        self.assertIn("config.yaml", detail)
        self.assertTrue(shim_kept)

    def test_install_started_during_the_wait_stops_the_cleanup(self) -> None:
        # GAP-2149: a release install.ps1 took its lock in the data folder
        # while the cleanup waited; the cleanup must leave that install alone.
        def on_wait(status_path: Path) -> None:
            (status_path.parent.parent / "data" / ".install.lock").mkdir(exist_ok=True)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            result = self._run(root, on_wait=on_wait)
            kept = [(root / "bin" / "defenseclaw.cmd").exists(), (root / "data" / "config.yaml").exists()]
        self.assertEqual(result["status"], "superseded")
        self.assertIn("nothing needs to be removed by hand", result["detail"])
        self.assertEqual(kept, [True, True])

    def test_leftover_install_lock_does_not_stop_the_cleanup(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            lock = root / "data" / ".install.lock"
            lock.mkdir(parents=True)
            os.utime(lock, (time.time() - 3600, time.time() - 3600))
            result = self._run(root)
        self.assertEqual(result, {"status": "succeeded"})


def _left_detail(install_root: str, data_dir: str, *, launchers_removed: bool) -> str:
    from defenseclaw.commands import windows_uninstall_helper as helper

    error = OSError("could not remove")
    error.__cause__ = OSError(145, "The directory is not empty")
    plan = {
        "install_root": install_root,
        "managed_venv": os.path.join(data_dir, ".venv"),
        "remove_empty_install_root": True,
    }
    return helper._data_left_detail(plan, data_dir, error, launchers_removed=launchers_removed)


class PrintedStepTests(unittest.TestCase):
    """The step a failed cleanup prints holds a path only where the shell reads it as typed (GAP-2623)."""

    def test_folder_with_a_percent_sign_gets_no_command(self) -> None:
        # Command Prompt expands %USERNAME% inside the quotes too: rd /s /q
        # would remove the folder named after the user instead.
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = os.path.join(tmp, "%USERNAME%")
            os.mkdir(data_dir)
            detail = _left_detail(os.path.join(tmp, "bin"), data_dir, launchers_removed=True)
        self.assertNotIn("rd /s /q", detail)
        self.assertIn(f"remove the folder {data_dir} in File Explorer.", detail)

    def test_plain_folder_keeps_the_command_prompt_step(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = os.path.join(tmp, "data dir")
            os.mkdir(data_dir)
            detail = _left_detail(os.path.join(tmp, "bin"), data_dir, launchers_removed=True)
        self.assertIn(f'remove the folder: in Command Prompt, run rd /s /q "{data_dir}".', detail)

    def test_launcher_folder_the_shells_would_expand_gets_no_command_with_its_path(self) -> None:
        for name in ("%USERNAME%", "a$HOME", "tick`n", "curly\u201cquote", "curly\u201dquote", "curly\u201equote"):
            with self.subTest(name=name), tempfile.TemporaryDirectory() as tmp:
                install_root = os.path.join(tmp, name)
                os.mkdir(install_root)
                Path(install_root, "defenseclaw.cmd").write_text("@echo off\r\n", encoding="utf-8")
                detail = _left_detail(install_root, os.path.join(tmp, "data"), launchers_removed=False)
                self.assertNotIn("run &", detail)
                self.assertIn(
                    f"open a terminal in the folder {install_root} (in File Explorer: right-click it, "
                    "Open in Terminal) and run .\\defenseclaw.cmd uninstall --all --binaries --yes again.",
                    detail,
                )


@unittest.skipUnless(os.name == "nt", "runs the printed step in Command Prompt")
class PrintedStepCommandPromptNativeTests(unittest.TestCase):
    """The printed removal step, run as printed by cmd.exe, removes only the folder it names (GAP-2623)."""

    @staticmethod
    def _run_printed_step(detail: str) -> bool:
        match = re.search(r'run (rd /s /q "[^"]+")', detail)
        if match is None:
            return False
        cmd = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "cmd.exe")
        # The string form: cmd.exe gets the step exactly as printed.
        subprocess.run(f'"{cmd}" /d /c {match.group(1)}', check=False, capture_output=True, timeout=60)
        return True

    def test_step_for_a_folder_named_with_a_variable_removes_no_other_folder(self) -> None:
        user = os.environ["USERNAME"]
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = os.path.join(tmp, "%USERNAME%")
            other = os.path.join(tmp, user)
            for folder in (data_dir, other):
                os.mkdir(folder)
                Path(folder, "keep.txt").write_text("keep", encoding="utf-8")
            detail = _left_detail(os.path.join(tmp, "bin"), data_dir, launchers_removed=True)
            ran = self._run_printed_step(detail)
            other_kept = os.path.exists(os.path.join(other, "keep.txt"))
        self.assertTrue(other_kept, f"the printed step removed {other}: {detail}")
        self.assertFalse(ran)

    def test_step_for_a_plain_folder_removes_that_folder(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = os.path.join(tmp, "data dir")
            beside = os.path.join(tmp, "beside")
            for folder in (data_dir, beside):
                os.makedirs(os.path.join(folder, "logs"))
                Path(folder, "logs", "a.jsonl").write_text("a", encoding="utf-8")
            detail = _left_detail(os.path.join(tmp, "bin"), data_dir, launchers_removed=True)
            ran = self._run_printed_step(detail)
            state = [os.path.exists(data_dir), os.path.exists(os.path.join(beside, "logs", "a.jsonl"))]
        self.assertTrue(ran)
        self.assertEqual(state, [False, True])


class DeferredLauncherAncestryTests(unittest.TestCase):
    def test_direct_cmd_uninstall_waits_for_shell_after_native_launcher(self) -> None:
        from unittest.mock import patch

        from defenseclaw.commands import windows_uninstall_helper as helper

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            scripts = root / "data" / ".venv" / "Scripts"
            native = root / "bin" / "defenseclaw.exe"
            images = {
                2: str(scripts / "python.exe"),
                3: str(native),
                4: str(root / "system" / "cmd.exe"),
                5: str(root / "system" / "powershell.exe"),
            }

            class Kernel:
                def __init__(self) -> None:
                    self.closed: list[int] = []

                def OpenProcess(self, _rights: int, _inherit: bool, pid: int) -> int:
                    return pid

                def QueryFullProcessImageNameW(self, handle: int, _flags: int, image, _size) -> bool:
                    image.value = images[handle]
                    return True

                def CloseHandle(self, handle: int) -> None:
                    self.closed.append(handle)

            kernel = Kernel()
            plan = {"parent_pid": 1, "managed_venv": str(scripts.parent), "install_root": str(native.parent)}
            with patch.object(helper, "_kernel32", return_value=kernel):
                for parents, want in (
                    ({1: 2, 2: 3, 3: 4, 4: 5}, [(2, 15.0), (3, 15.0), (4, 5.0)]),
                    ({1: 2, 2: 4, 4: 5}, [(2, 15.0), (4, 5.0)]),
                    ({1: 3, 3: 5}, [(3, 15.0)]),
                ):
                    with self.subTest(parents=parents), patch.object(helper, "_parent_pids", return_value=parents):
                        self.assertEqual(helper._open_launchers(plan), want)

    def test_cmd_resume_window_starts_after_launchers_exit(self) -> None:
        from unittest.mock import patch

        from defenseclaw.commands import windows_uninstall_helper as helper

        clock = [0.0]
        waits: list[tuple[int, int]] = []

        class Kernel:
            def WaitForSingleObject(self, handle: int, timeout: int) -> None:
                waits.append((handle, timeout))
                if handle == 2:
                    clock[0] += 10.0
                elif handle == 3:
                    clock[0] += 7.0

        with patch.object(helper.time, "monotonic", side_effect=lambda: clock[0]):
            helper._wait_launchers(Kernel(), [(2, 15.0), (3, 15.0), (4, 5.0)])
        self.assertEqual(waits, [(2, 15000), (3, 5000), (4, 5000)])


@unittest.skipUnless(sys.platform == "win32", "Windows file locking regression")
class WindowsManagedVenvResetTests(unittest.TestCase):
    def test_windows_process_access_mask_constants_preserve_required_rights(self) -> None:
        from defenseclaw.commands import cmd_uninstall

        access_mask = (
            cmd_uninstall._WIN_SYNCHRONIZE  # noqa: SLF001
            | cmd_uninstall._WIN_PROCESS_QUERY_LIMITED_INFORMATION  # noqa: SLF001
        )

        self.assertEqual(access_mask, 0x00101000)

    def test_deferred_helper_waits_for_managed_runtime_launchers(self) -> None:
        # A venv's Scripts/python.exe launcher starts the base interpreter and
        # waits on it, as Scripts/defenseclaw.exe does beneath defenseclaw.cmd.
        source = Path(__file__).resolve().parents[1] / "defenseclaw" / "commands" / "windows_uninstall_helper.py"
        with tempfile.TemporaryDirectory() as tmp:
            managed_venv = Path(tmp) / "data" / ".venv"
            venv.EnvBuilder(with_pip=False).create(managed_venv)
            # The helper is standard-library-only; load it without the package.
            probe = textwrap.dedent(
                f"""
                import importlib.util, os
                spec = importlib.util.spec_from_file_location("helper", {str(source)!r})
                helper = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(helper)
                plan = {{
                    "managed_venv": {str(managed_venv)!r},
                    "install_root": {str(Path(tmp) / "bin")!r},
                    "parent_pid": os.getpid(),
                }}
                print([limit for _handle, limit in helper._open_launchers(plan)])
                """
            )
            result = subprocess.run(
                [str(managed_venv / "Scripts" / "python.exe"), "-I", "-c", probe],
                capture_output=True,
                text=True,
                timeout=60,
                check=True,
            )
            # The venv launcher only: the test runner above it is not cmd.exe.
            self.assertEqual(result.stdout.strip(), "[15.0]", result.stderr)

    def test_deferred_helper_accepts_utf8_shim_for_non_ascii_profile(self) -> None:
        from defenseclaw.commands import windows_uninstall_helper

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            profile = root / "kévin profile"
            install_root = profile / ".local" / "bin"
            data_dir = profile / ".defenseclaw"
            managed_venv = data_dir / ".venv"
            install_root.mkdir(parents=True)
            managed_venv.mkdir(parents=True)
            target = install_root / "defenseclaw-gateway.exe"
            target.write_bytes(b"MZfixture")
            (install_root / "defenseclaw.cmd").write_text(
                f'@echo off\r\n"{managed_venv / "Scripts" / "defenseclaw.exe"}" %*\r\n',
                encoding="utf-8",
                newline="",
            )
            plan = {
                "install_root": str(install_root),
                "data_dir": str(data_dir),
                "managed_venv": str(managed_venv),
                "protected_paths": [],
                "binary_targets": [str(target)],
                "remove_data_dir": False,
            }

            _install_root, _data_dir, targets = windows_uninstall_helper._validate_plan(plan)

            self.assertEqual(targets, [os.path.normcase(os.path.abspath(target))])

    def test_deferred_helper_rejects_unowned_target_and_reports_failure(self) -> None:
        source = Path(__file__).resolve().parents[1] / "defenseclaw" / "commands" / "windows_uninstall_helper.py"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            helper = root / "helper.py"
            manifest = root / "plan.json"
            status = root / "status.json"
            ready = root / "ready.json"
            shutil.copyfile(source, helper)
            manifest.write_text(
                json.dumps(
                    {
                        "parent_pid": os.getpid(),
                        "parent_executable": os.path.realpath(sys._base_executable),
                        "install_root": str(root / "bin"),
                        "data_dir": str(root / "data"),
                        "managed_venv": str(root / "data" / ".venv"),
                        "protected_paths": [str(root)],
                        "binary_targets": [str(root / "outside" / "defenseclaw.cmd")],
                        "remove_data_dir": False,
                        "ready_path": str(ready),
                        "status_path": str(status),
                    }
                ),
                encoding="utf-8",
            )

            result = subprocess.run(
                [sys._base_executable, "-I", str(helper), str(manifest)],
                capture_output=True,
                check=False,
            )

            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(json.loads(status.read_text(encoding="utf-8"))["status"], "failed")
            self.assertFalse(ready.exists())

    def test_reset_from_managed_venv_with_loaded_native_module(self) -> None:
        repo_cli = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home = root / "user-home"
            data_dir = home / ".defenseclaw"
            managed_venv = data_dir / ".venv"
            home.mkdir()
            venv.EnvBuilder(with_pip=False, system_site_packages=True).create(managed_venv)
            python = managed_venv / "Scripts" / "python.exe"
            site_packages = managed_venv / "Lib" / "site-packages"
            inherited = next(Path(path) for path in sys.path if path.lower().endswith("site-packages"))
            (site_packages / "test-runtime.pth").write_text(f"{inherited}\n{repo_cli}\n", encoding="utf-8")

            for relative in (
                "config.yaml",
                "audit.db",
                "logs/gateway.log",
                "policies/default.yaml",
                "quarantine/finding.json",
                "tokens/session",
                "future-state/value.bin",
            ):
                target = data_dir / relative
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text("reset me", encoding="utf-8")

            bootstrap = root / "invoke_reset.py"
            bootstrap.write_text(
                textwrap.dedent(
                    """
                    import importlib.util
                    import shutil
                    import sys
                    from pathlib import Path

                    source = Path(importlib.util.find_spec("_bz2").origin)
                    loaded = Path(sys.prefix) / "loaded-native" / source.name
                    loaded.parent.mkdir()
                    shutil.copy2(source, loaded)
                    sys.modules.pop("_bz2", None)
                    spec = importlib.util.spec_from_file_location("_bz2", loaded)
                    module = importlib.util.module_from_spec(spec)
                    sys.modules["_bz2"] = module
                    spec.loader.exec_module(module)

                    from defenseclaw.main import main
                    sys.argv = ["defenseclaw", "reset", "--yes"]
                    main()
                    """
                ),
                encoding="utf-8",
            )
            env = os.environ.copy()
            env.update(
                {
                    "DEFENSECLAW_HOME": str(data_dir),
                    "HOME": str(home),
                    "USERPROFILE": str(home),
                    "PYTHONPATH": str(repo_cli),
                    "PATH": str(managed_venv / "Scripts"),
                    "PYTHONUTF8": "1",
                }
            )

            reset = subprocess.run(
                [str(python), str(bootstrap)],
                env=env,
                capture_output=True,
                check=False,
            )
            output = (reset.stdout + reset.stderr).decode("utf-8")
            self.assertEqual(reset.returncode, 0, output)
            self.assertIn(
                "Reset complete. Run 'defenseclaw quickstart' to reinstall.",
                output,
            )
            self.assertTrue(python.is_file())
            self.assertEqual({path.name for path in data_dir.iterdir()}, {".venv"})

            version = subprocess.run(
                [str(python), "-m", "defenseclaw.main", "--version"],
                env=env,
                capture_output=True,
                check=False,
            )
            self.assertEqual(version.returncode, 0, version.stderr.decode("utf-8"))
            self.assertIn("defenseclaw", version.stdout.decode("utf-8").lower())

            status = subprocess.run(
                [str(python), "-m", "defenseclaw.main", "status"],
                env=env,
                capture_output=True,
                check=False,
            )
            status_output = (status.stdout + status.stderr).decode("utf-8")
            self.assertNotEqual(status.returncode, 0)
            self.assertIn("run 'defenseclaw init' first", status_output)
            self.assertEqual({path.name for path in data_dir.iterdir()}, {".venv"})

    def test_full_uninstall_defers_running_managed_venv_and_removes_windows_launchers(self) -> None:
        repo_cli = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home = root / "user-home"
            data_dir = home / ".defenseclaw"
            managed_venv = data_dir / ".venv"
            install_root = home / ".local" / "bin"
            home.mkdir()
            install_root.mkdir(parents=True)
            venv.EnvBuilder(with_pip=False, system_site_packages=True).create(managed_venv)
            python = managed_venv / "Scripts" / "python.exe"
            site_packages = managed_venv / "Lib" / "site-packages"
            inherited = next(Path(path) for path in sys.path if path.lower().endswith("site-packages"))
            (site_packages / "test-runtime.pth").write_text(f"{inherited}\n{repo_cli}\n", encoding="utf-8")
            (data_dir / "audit.db").write_bytes(b"disposable")

            launchers = tuple(
                install_root / name for name in ("defenseclaw.cmd", "defenseclaw-gateway.exe", "defenseclaw-hook.exe")
            )
            for launcher in launchers:
                launcher.write_text("disposable test artifact", encoding="utf-8")
            launchers[0].write_text(
                f'@echo off\n"{managed_venv / "Scripts" / "defenseclaw.exe"}" %*\n',
                encoding="ascii",
            )
            unrelated = install_root / "keep.txt"
            unrelated.write_text("preserve", encoding="utf-8")

            bootstrap = root / "invoke_uninstall.py"
            bootstrap.write_text(
                textwrap.dedent(
                    """
                    from defenseclaw.commands import cmd_uninstall
                    cmd_uninstall._stop_gateway = lambda plan: None
                    from defenseclaw.main import main
                    import sys
                    sys.argv = ["defenseclaw", "uninstall", "--all", "--binaries", "--yes"]
                    main()
                    """
                ),
                encoding="utf-8",
            )
            env = os.environ.copy()
            env.update(
                {
                    "DEFENSECLAW_HOME": str(data_dir),
                    "HOME": str(home),
                    "USERPROFILE": str(home),
                    "PYTHONPATH": str(repo_cli),
                    "PATH": str(managed_venv / "Scripts"),
                    "PYTHONUTF8": "1",
                }
            )

            uninstall = subprocess.run(
                [str(python), str(bootstrap)],
                env=env,
                capture_output=True,
                check=False,
            )
            output = (uninstall.stdout + uninstall.stderr).decode("utf-8")
            self.assertEqual(uninstall.returncode, 0, output)
            self.assertIn("deferred cleanup: scheduled", output)
            match = re.search(r"the result is written to (.+?\.json), kept for you to read", output)
            self.assertIsNotNone(match, output)
            status_path = Path(match.group(1))

            def finished() -> bool:
                try:
                    status = json.loads(status_path.read_text(encoding="utf-8"))["status"]
                    return status not in ("scheduled", "removing")
                except (OSError, ValueError):
                    return False

            deadline = time.monotonic() + 30
            while time.monotonic() < deadline and (
                data_dir.exists() or any(path.exists() for path in launchers) or not finished()
            ):
                time.sleep(0.1)

            self.assertFalse(data_dir.exists())
            self.assertFalse(any(path.exists() for path in launchers))
            self.assertEqual(unrelated.read_text(encoding="utf-8"), "preserve")
            self.assertEqual(json.loads(status_path.read_text(encoding="utf-8"))["status"], "succeeded")
            status_path.unlink()

            repeated = subprocess.run(
                [sys.executable, str(bootstrap)],
                env=env,
                capture_output=True,
                check=False,
            )
            repeated_output = (repeated.stdout + repeated.stderr).decode("utf-8")
            self.assertEqual(repeated.returncode, 0, repeated_output)
            # The plan lists only launchers that exist, so a repeat names none.
            self.assertNotIn("defenseclaw.cmd", repeated_output)
