# Copyright 2026 Cisco Systems, Inc. and its affiliates
# SPDX-License-Identifier: Apache-2.0

"""A hook of a still-open agent session must not fail the data removal.

`defenseclaw uninstall --all --binaries --yes` ended with "could not remove
data directory: Directory not empty" when a Claude Code session that stayed
open fired a hook while the folder was being emptied: the hook logged its
failure into logs/ of the folder after the scan. The removal then stopped, the
binaries stayed, and the launchers pointed into the virtual environment that
was already gone, so a second uninstall answered "command not found". The
removal now scans and empties again, takes the virtual environment last, and
keeps it when anything else fails.
"""

from __future__ import annotations

import contextlib
import errno
import io
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import click

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from defenseclaw.commands import cmd_uninstall  # noqa: E402


def _data_dir(root: str) -> Path:
    data_dir = Path(root) / ".defenseclaw"
    (data_dir / ".venv" / "bin").mkdir(parents=True)
    (data_dir / ".venv" / "bin" / "defenseclaw").write_text("cli", encoding="utf-8")
    (data_dir / "config.yaml").write_text("config", encoding="utf-8")
    (data_dir / "policies").mkdir()
    (data_dir / "policies" / "default.yaml").write_text("p", encoding="utf-8")
    (data_dir / "logs").mkdir()
    (data_dir / "logs" / "gateway.jsonl").write_text("line", encoding="utf-8")
    return data_dir


def _hook_failure(data_dir: Path) -> None:
    """What a failing hook of the open session does: log into the folder."""
    logs = data_dir / "logs"
    logs.mkdir(exist_ok=True)
    (logs / "hook-failures.jsonl").write_text('{"outcome":"fail_closed"}\n', encoding="utf-8")


class OpenSessionHookDuringRemovalTest(unittest.TestCase):
    def setUp(self):
        sleeper = patch.object(cmd_uninstall.time, "sleep")
        sleeper.start()
        self.addCleanup(sleeper.stop)

    def _remove(self, data_dir: Path) -> None:
        with contextlib.redirect_stdout(io.StringIO()):
            cmd_uninstall._remove_data_dir(str(data_dir))

    def test_hook_logs_after_the_scan_and_the_folder_is_still_removed(self):
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = _data_dir(tmp)
            real_rmdir = os.rmdir
            fired: list[str] = []

            def hook_fires_before_the_last_rmdir(path, *args, **kwargs):
                if os.fspath(path) == str(data_dir) and not fired:
                    fired.append("hook")
                    _hook_failure(data_dir)
                return real_rmdir(path, *args, **kwargs)

            with patch.object(cmd_uninstall.os, "rmdir", side_effect=hook_fires_before_the_last_rmdir):
                self._remove(data_dir)

            self.assertEqual(fired, ["hook"])
            self.assertFalse(data_dir.exists())

    def test_hook_logs_while_logs_folder_is_removed(self):
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = _data_dir(tmp)
            real_rmdir = os.rmdir
            fired: list[str] = []

            def hook_fires_inside_logs(path, *args, **kwargs):
                if os.fspath(path) == str(data_dir / "logs") and not fired:
                    fired.append("hook")
                    (data_dir / "logs" / "hook-failures.jsonl").write_text("{}\n", encoding="utf-8")
                return real_rmdir(path, *args, **kwargs)

            with patch.object(cmd_uninstall.os, "rmdir", side_effect=hook_fires_inside_logs):
                self._remove(data_dir)

            self.assertEqual(fired, ["hook"])
            self.assertFalse(data_dir.exists())

    def test_virtual_environment_goes_after_every_other_entry(self):
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = _data_dir(tmp)
            order: list[str] = []
            real_remove = cmd_uninstall._remove_tree_entry

            def record(entry):
                order.append(entry.name)
                return real_remove(entry)

            with patch.object(cmd_uninstall, "_remove_tree_entry", side_effect=record):
                self._remove(data_dir)

            self.assertEqual(order[-1], ".venv")
            self.assertEqual(set(order), {".venv", "config.yaml", "policies", "logs"})
            self.assertFalse(data_dir.exists())

    def test_a_failure_keeps_the_virtual_environment_so_the_cli_still_runs(self):
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = _data_dir(tmp)
            real_unlink = os.unlink

            def denied(path, *args, **kwargs):
                if os.path.basename(os.fspath(path)) == "default.yaml":
                    raise PermissionError(errno.EACCES, "Permission denied", os.fspath(path))
                return real_unlink(path, *args, **kwargs)

            with patch.object(cmd_uninstall.os, "unlink", side_effect=denied), self.assertRaises(OSError):
                self._remove(data_dir)

            self.assertTrue((data_dir / ".venv" / "bin" / "defenseclaw").is_file())

    def test_a_writer_that_never_stops_fails_after_a_bounded_number_of_scans(self):
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = _data_dir(tmp)
            real_rmdir = os.rmdir
            attempts: list[int] = []

            def hook_always_fires(path, *args, **kwargs):
                if os.fspath(path) == str(data_dir):
                    attempts.append(1)
                    _hook_failure(data_dir)
                return real_rmdir(path, *args, **kwargs)

            with (
                patch.object(cmd_uninstall.os, "rmdir", side_effect=hook_always_fires),
                self.assertRaises(OSError) as raised,
            ):
                self._remove(data_dir)

            self.assertEqual(len(attempts), cmd_uninstall._DATA_DIR_REMOVAL_ATTEMPTS)
            self.assertIn("could not remove data directory", str(raised.exception))

    def test_an_error_that_is_not_a_late_write_is_not_retried(self):
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = _data_dir(tmp)
            real_unlink = os.unlink
            seen: list[str] = []

            def denied(path, *args, **kwargs):
                if os.path.basename(os.fspath(path)) == "default.yaml":
                    seen.append("denied")
                    raise PermissionError(errno.EACCES, "Permission denied", os.fspath(path))
                return real_unlink(path, *args, **kwargs)

            with patch.object(cmd_uninstall.os, "unlink", side_effect=denied), self.assertRaises(OSError):
                self._remove(data_dir)

            self.assertEqual(seen, ["denied"])


def _victim(root: str) -> Path:
    """A folder that is not the data folder, shaped so that a scan of it would remove its files."""
    victim = Path(root) / "victim"
    (victim / "logs").mkdir(parents=True)
    (victim / "logs" / "keep-log.txt").write_text("keep", encoding="utf-8")
    (victim / "config.yaml").write_text("keep", encoding="utf-8")
    (victim / "keep.txt").write_text("keep", encoding="utf-8")
    return victim


def _swap_for_link(data_dir: Path, victim: Path) -> None:
    """Move the data folder away and put a link to *victim* at its path."""
    os.rename(data_dir, data_dir.with_name(".defenseclaw-moved"))
    os.symlink(victim, data_dir)


def _swap_for_other_folder(data_dir: Path, victim: Path) -> None:
    """Move the data folder away and put a different real folder at its path."""
    os.rename(data_dir, data_dir.with_name(".defenseclaw-moved"))
    os.rename(victim, data_dir)


class DataFolderSwappedDuringRetryTest(unittest.TestCase):
    """The guards run again at every retry: a swapped folder is never emptied."""

    def setUp(self):
        sleeper = patch.object(cmd_uninstall.time, "sleep")
        self.sleep = sleeper.start()
        self.addCleanup(sleeper.stop)

    def _remove(self, data_dir: Path) -> None:
        with contextlib.redirect_stdout(io.StringIO()):
            cmd_uninstall._remove_data_dir(str(data_dir))

    def _swap_during_the_pause_after_the_last_rmdir(self, data_dir: Path, swap) -> None:
        """A writer fails the final rmdir once; the folder is swapped during the pause that follows."""
        real_rmdir = os.rmdir
        fired: list[str] = []

        def hook_fires_before_the_last_rmdir(path, *args, **kwargs):
            if os.fspath(path) == str(data_dir) and not fired:
                fired.append("hook")
                _hook_failure(data_dir)
            return real_rmdir(path, *args, **kwargs)

        self.sleep.side_effect = lambda *_: swap()
        with patch.object(cmd_uninstall.os, "rmdir", side_effect=hook_fires_before_the_last_rmdir):
            self._remove(data_dir)

    @unittest.skipIf(sys.platform == "win32", "needs a symlink")
    def test_folder_swapped_for_a_link_before_the_next_scan_is_not_emptied(self):
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = _data_dir(tmp)
            victim = _victim(tmp)
            with self.assertRaises(click.ClickException) as raised:
                self._swap_during_the_pause_after_the_last_rmdir(data_dir, lambda: _swap_for_link(data_dir, victim))

            self.assertIn("symlink or reparse-point", str(raised.exception.message))
            self.assertEqual(
                sorted(p.name for p in victim.iterdir()), ["config.yaml", "keep.txt", "logs"], "the link target stays"
            )
            self.assertTrue((victim / "logs" / "keep-log.txt").is_file())

    def test_folder_swapped_for_another_folder_before_the_next_scan_is_not_emptied(self):
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = _data_dir(tmp)
            victim = _victim(tmp)
            with self.assertRaises(click.ClickException) as raised:
                self._swap_during_the_pause_after_the_last_rmdir(
                    data_dir, lambda: _swap_for_other_folder(data_dir, victim)
                )

            self.assertIn("replaced while it was being removed", str(raised.exception.message))
            self.assertTrue((data_dir / "keep.txt").is_file())
            self.assertTrue((data_dir / "logs" / "keep-log.txt").is_file())

    @unittest.skipIf(sys.platform == "win32", "needs a symlink")
    def test_folder_swapped_for_a_link_during_an_entry_retry_is_not_emptied(self):
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = _data_dir(tmp)
            victim = _victim(tmp)
            real_remove = cmd_uninstall._remove_tree_entry
            fired: list[str] = []

            def late_write_into_logs(entry):
                if entry.name == "logs" and not fired:
                    fired.append("hook")
                    raise OSError(errno.ENOTEMPTY, "Directory not empty", entry.path)
                return real_remove(entry)

            self.sleep.side_effect = lambda *_: _swap_for_link(data_dir, victim)
            with (
                patch.object(cmd_uninstall, "_remove_tree_entry", side_effect=late_write_into_logs),
                self.assertRaises(click.ClickException),
            ):
                self._remove(data_dir)

            self.assertEqual(fired, ["hook"])
            self.assertTrue((victim / "logs" / "keep-log.txt").is_file())
            self.assertTrue((victim / "config.yaml").is_file())

    def test_folder_removed_by_another_uninstall_during_the_pause_is_done(self):
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = _data_dir(tmp)
            self._swap_during_the_pause_after_the_last_rmdir(data_dir, lambda: shutil.rmtree(data_dir))

            self.assertFalse(data_dir.exists())

    def test_unswapped_folder_still_retries_and_is_removed(self):
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = _data_dir(tmp)
            self._swap_during_the_pause_after_the_last_rmdir(data_dir, lambda: None)

            self.assertFalse(data_dir.exists())


class WriterThatNeverStopsTest(unittest.TestCase):
    """Every retry fails: the CLI must not be left pointing into a removed virtual environment."""

    def setUp(self):
        sleeper = patch.object(cmd_uninstall.time, "sleep")
        sleeper.start()
        self.addCleanup(sleeper.stop)

    def _always_writing(self, data_dir: Path):
        real_rmdir = os.rmdir

        def hook_always_fires(path, *args, **kwargs):
            if os.fspath(path) == str(data_dir):
                _hook_failure(data_dir)
            return real_rmdir(path, *args, **kwargs)

        return patch.object(cmd_uninstall.os, "rmdir", side_effect=hook_always_fires)

    def test_the_late_write_is_its_own_error_and_other_failures_are_not(self):
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = _data_dir(tmp)
            with self._always_writing(data_dir), contextlib.redirect_stdout(io.StringIO()):
                with self.assertRaises(cmd_uninstall._DataDirLateWriteError):
                    cmd_uninstall._remove_data_dir(str(data_dir))

        with tempfile.TemporaryDirectory() as tmp:
            data_dir = _data_dir(tmp)
            real_unlink = os.unlink

            def denied(path, *args, **kwargs):
                if os.path.basename(os.fspath(path)) == "default.yaml":
                    raise PermissionError(errno.EACCES, "Permission denied", os.fspath(path))
                return real_unlink(path, *args, **kwargs)

            with patch.object(cmd_uninstall.os, "unlink", side_effect=denied), self.assertRaises(OSError) as raised:
                with contextlib.redirect_stdout(io.StringIO()):
                    cmd_uninstall._remove_data_dir(str(data_dir))
            self.assertNotIsInstance(raised.exception, cmd_uninstall._DataDirLateWriteError)

    def _execute(self, plan, binary_calls: list[str]):
        with (
            patch.object(cmd_uninstall, "_validate_plan"),
            patch.object(cmd_uninstall, "_render_execution_result"),
            patch.object(cmd_uninstall, "_remove_binaries", side_effect=lambda _plan=None: binary_calls.append("run")),
            patch.object(cmd_uninstall, "_remove_install_bookkeeping"),
            patch.object(cmd_uninstall, "_remove_empty_plugin_cache"),
        ):
            return cmd_uninstall._execute_plan(plan)

    def test_binary_removal_still_runs_and_the_folder_is_reported_as_left(self):
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = _data_dir(tmp)
            plan = cmd_uninstall.UninstallPlan(
                data_dir=str(data_dir), store_dir=str(data_dir), remove_data_dir=True, remove_binaries=True
            )
            binary_calls: list[str] = []
            with self._always_writing(data_dir):
                result = self._execute(plan, binary_calls)

            self.assertEqual(binary_calls, ["run"])
            left = cmd_uninstall._phases_left(result)
            self.assertEqual([phase.name for phase in left], [cmd_uninstall._DATA_FOLDER_LEFT_PHASE])
            # Linux: "Directory not empty"; Windows: "[WinError 145] The directory is not empty".
            self.assertRegex(left[0].detail, r"(?i)directory( is)? not empty")
            self.assertIn(str(data_dir), left[0].next_steps[0])
            self.assertFalse((data_dir / ".venv").exists())

    def test_a_failure_that_is_not_a_late_write_still_stops_before_binary_removal(self):
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = _data_dir(tmp)
            plan = cmd_uninstall.UninstallPlan(
                data_dir=str(data_dir), store_dir=str(data_dir), remove_data_dir=True, remove_binaries=True
            )
            binary_calls: list[str] = []
            real_unlink = os.unlink

            def denied(path, *args, **kwargs):
                if os.path.basename(os.fspath(path)) == "default.yaml":
                    raise PermissionError(errno.EACCES, "Permission denied", os.fspath(path))
                return real_unlink(path, *args, **kwargs)

            with patch.object(cmd_uninstall.os, "unlink", side_effect=denied), self.assertRaises(click.ClickException):
                self._execute(plan, binary_calls)

            self.assertEqual(binary_calls, [])
            self.assertTrue((data_dir / ".venv" / "bin" / "defenseclaw").is_file())


if __name__ == "__main__":
    unittest.main()
