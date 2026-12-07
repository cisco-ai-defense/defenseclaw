"""The generator retains only checked output and its logs."""

import importlib.util
import os
import signal
import subprocess
import sys
import tempfile
import time
import unittest
import uuid
from pathlib import Path
from unittest import mock

MODULE = Path(__file__).with_name("det111-clean-v1.py")
SPEC = importlib.util.spec_from_file_location("det111_clean", MODULE)
clean = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(clean)


class CleanTest(unittest.TestCase):
    def _fake_runner(self, root, source, shards=1, preexisting=None):
        bindir = root / "bin"
        bindir.mkdir()
        out = root / "out"
        if preexisting:
            out.mkdir()
            for name in preexisting:
                (out / name).write_text(name)
        fake_test = root / "gw.test"
        fake_test.write_text(source)
        fake_test.chmod(0o700)
        fake_go = bindir / "go"
        fake_go.write_text(
            '#!/bin/sh\nwhile [ "$#" -gt 0 ]; do\n'
            '  if [ "$1" = -o ]; then shift; cp "$DET111_FAKE_TEST" "$1"; exit $?; fi\n'
            "  shift\ndone\nexit 2\n"
        )
        fake_go.chmod(0o700)
        env = {**os.environ, "PATH": str(bindir) + os.pathsep + os.environ["PATH"]}
        env.update(DET111_BUILD_SCRATCH=str(root / "build"), DET111_FAKE_TEST=str(fake_test))
        proc = subprocess.Popen(
            ["bash", str(Path(__file__).with_name("det111-run-v5.sh")), str(out), str(shards)],
            cwd=Path(__file__).parents[3],
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )
        return proc, out

    def test_successful_runner_removes_its_shard_artifacts(self):
        source = (
            "#!/usr/bin/env python3\n"
            "import os\n"
            "out = os.environ['DET111_OUT']\n"
            "with open(out, 'w') as f:\n"
            "    f.write('key|default|hook-cc|allow NONE\\n')\n"
            "    f.write('#DET111_TRAILER rows=1 lines=1 errors=0 shard=0/1\\n')\n"
            "with open(out + '.meta', 'w') as f: f.write('meta\\n')\n"
            "print('DET111_ROWS=1 LINES=1 ERRORS=0')\n"
        )
        with tempfile.TemporaryDirectory() as d:
            proc, out = self._fake_runner(Path(d), source)
            output, _ = proc.communicate(timeout=15)
            self.assertEqual(proc.returncode, 0, output)
            self.assertIn("DET111RUN rows=1 lines=1 errors=0 shards=1 bad=0", output)
            self.assertEqual(
                {p.name for p in out.iterdir()},
                {"rows.txt", "meta.tsv", "skipped.txt", "stamp.txt", "log-0.txt"},
            )
            self.assertEqual((out / "rows.txt").read_text(), "key|default|hook-cc|allow NONE\n")

    def test_hangup_stops_shard_before_cleanup(self):
        source = (
            "#!/usr/bin/env python3\n"
            "import os, signal, time\n"
            "out = os.environ['DET111_OUT']\n"
            "def stop(_signum, _frame):\n"
            "    time.sleep(0.5)\n"
            "    with open(out, 'a') as f: f.write('late on stop\\n')\n"
            "    raise SystemExit(143)\n"
            "signal.signal(signal.SIGTERM, stop)\n"
            "with open(out, 'w') as f: f.write('partial\\n')\n"
            "time.sleep(3)\n"
            "with open(out, 'a') as f: f.write('late\\n')\n"
        )
        with tempfile.TemporaryDirectory() as d:
            proc, out = self._fake_runner(Path(d), source)
            shard_pid = None
            try:
                deadline = time.monotonic() + 15
                while time.monotonic() < deadline:
                    if (out / "pid-0").exists() and (out / "rows-0.txt").exists():
                        shard_pid = int((out / "pid-0").read_text())
                        break
                    time.sleep(0.05)
                else:
                    self.fail("fake HUP shard did not start")
                proc.send_signal(signal.SIGHUP)
                output, _ = proc.communicate(timeout=10)
                time.sleep(2)
                self.assertEqual(proc.returncode, 143, output)
                self.assertEqual({p.name for p in out.iterdir()}, {"DET111GEN.FAIL", "log-0.txt"})
            finally:
                if shard_pid is not None:
                    try:
                        environ = (Path("/proc") / str(shard_pid) / "environ").read_bytes()
                        if b"DET111_OUT=" + str(out / "rows-0.txt").encode() in environ:
                            os.kill(shard_pid, signal.SIGTERM)
                    except (FileNotFoundError, ProcessLookupError, PermissionError):
                        pass
                if proc.poll() is None:
                    proc.terminate()
                    proc.communicate(timeout=10)

    def test_failed_runner_keeps_preexisting_generation_files(self):
        source = (
            "#!/usr/bin/env python3\n"
            "import os\n"
            "with open(os.environ['DET111_OUT'], 'w') as f: f.write('partial\\n')\n"
            "raise SystemExit(1)\n"
        )
        preexisting = {"kit.txt", "noloss-ref.tsv", "props.txt", "props.tsv"}
        with tempfile.TemporaryDirectory() as d:
            proc, out = self._fake_runner(Path(d), source, preexisting=preexisting)
            output, _ = proc.communicate(timeout=15)
            self.assertEqual(proc.returncode, 1, output)
            self.assertEqual({p.name for p in out.iterdir()}, preexisting | {"log-0.txt", "DET111GEN.FAIL"})
            for name in preexisting:
                self.assertEqual((out / name).read_text(), name)

    def test_interrupt_with_large_environment_stops_active_shard(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            bindir = root / "bin"
            bindir.mkdir()
            out = root / "out"
            fake_test = root / "gw.test"
            fake_test.write_text(
                "#!/usr/bin/env python3\n"
                "import os, sys, time\n"
                "if os.getenv('DET111_REEXEC') != '1':\n"
                "    env = {'DET111_OUT': os.environ['DET111_OUT'], 'DET111_REEXEC': '1'}\n"
                "    env.update({f'DET111_PAD_{i:03}': 'x' * 1000 for i in range(240)})\n"
                "    env.update({k: v for k, v in os.environ.items() if k not in env})\n"
                "    os.execve(sys.executable, [sys.executable, __file__], env)\n"
                "with open(os.environ['DET111_OUT'], 'w') as f: f.write('partial\\n')\n"
                "time.sleep(8)\n"
            )
            fake_test.chmod(0o700)
            fake_go = bindir / "go"
            fake_go.write_text(
                '#!/bin/sh\nwhile [ "$#" -gt 0 ]; do\n'
                '  if [ "$1" = -o ]; then shift; cp "$DET111_FAKE_TEST" "$1"; exit $?; fi\n'
                "  shift\ndone\nexit 2\n"
            )
            fake_go.chmod(0o700)
            env = {**os.environ, "PATH": str(bindir) + os.pathsep + os.environ["PATH"]}
            env.update(DET111_BUILD_SCRATCH=str(root / "build"), DET111_FAKE_TEST=str(fake_test))
            script = Path(__file__).with_name("det111-run-v5.sh")
            repo = Path(__file__).parents[3]
            proc = subprocess.Popen(
                ["bash", str(script), str(out), "1"],
                cwd=repo,
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
            )
            shard_pid = None
            try:
                deadline = time.monotonic() + 15
                while time.monotonic() < deadline:
                    pid_file = out / "pid-0"
                    if pid_file.exists() and (out / "rows-0.txt").exists():
                        shard_pid = int(pid_file.read_text())
                        environ = (Path("/proc") / str(shard_pid) / "environ").read_bytes()
                        if len(environ) >= 200_000 and b"DET111_OUT=" + str(out / "rows-0.txt").encode() in environ:
                            break
                    time.sleep(0.05)
                else:
                    self.fail("large-environment shard did not start")
                started = time.monotonic()
                proc.send_signal(signal.SIGTERM)
                output, _ = proc.communicate(timeout=15)
                self.assertEqual(proc.returncode, 143, output)
                self.assertLess(time.monotonic() - started, 3, "TERM waited for a shard it failed to signal")
                self.assertEqual({p.name for p in out.iterdir()}, {"DET111GEN.FAIL", "log-0.txt"})
            finally:
                if shard_pid is not None:
                    try:
                        environ = (Path("/proc") / str(shard_pid) / "environ").read_bytes()
                        if b"DET111_OUT=" + str(out / "rows-0.txt").encode() in environ:
                            os.kill(shard_pid, signal.SIGTERM)
                    except (FileNotFoundError, ProcessLookupError, PermissionError):
                        pass
                if proc.poll() is None:
                    proc.terminate()
                    try:
                        proc.communicate(timeout=10)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        proc.communicate(timeout=10)

    def test_symlinked_fixture_parent_is_refused(self):
        with tempfile.TemporaryDirectory(dir="/var/tmp") as d:
            base = Path(d)
            target = base / "real-parent"
            target.mkdir()
            alias = base / "det111-nl"
            alias.symlink_to(target, target_is_directory=True)
            root = target / "det111gen-tmp.abcdef12"
            root.mkdir()
            sentinel = root / "keep"
            sentinel.write_text("keep")
            real_path_class = clean.Path

            def old_code_path(value):
                if value == "/var/tmp/det111-nl":
                    return alias
                return real_path_class(value)

            # The Path replacement lets this same behavior test run against the
            # parent path hardcoded by the old cleanup code.
            with (
                mock.patch.object(clean, "Path", side_effect=old_code_path),
                mock.patch.object(clean, "SCRATCH_PARENT", alias, create=True),
            ):
                with self.assertRaisesRegex(ValueError, "scratch path component is not a real directory"):
                    clean.clean_fixture(alias / root.name)
            self.assertEqual(sentinel.read_text(), "keep")

    def test_group_writable_fixture_parent_is_refused(self):
        with tempfile.TemporaryDirectory(dir="/var/tmp") as d:
            parent = Path(d) / "det111-nl"
            parent.mkdir(mode=0o777)
            parent.chmod(0o777)
            try:
                with mock.patch.object(clean, "SCRATCH_PARENT", parent):
                    with self.assertRaisesRegex(ValueError, "not group/world-writable"):
                        clean.open_scratch_parent()
            finally:
                parent.chmod(0o700)

    def test_symlinked_intermediate_component_is_refused(self):
        with tempfile.TemporaryDirectory(dir="/var/tmp") as d:
            base = Path(d)
            real = base / "real"
            real.mkdir()
            (real / "det111-nl").mkdir()
            alias = base / "alias"
            alias.symlink_to(real, target_is_directory=True)
            with mock.patch.object(clean, "SCRATCH_PARENT", alias / "det111-nl"):
                with self.assertRaisesRegex(ValueError, "scratch path component is not a real directory"):
                    clean.open_scratch_parent()

    def test_prepare_parent_refuses_symlink_before_work(self):
        with tempfile.TemporaryDirectory(dir="/var/tmp") as d:
            base = Path(d)
            real = base / "real-parent"
            real.mkdir()
            alias = base / "det111-nl"
            alias.symlink_to(real, target_is_directory=True)
            with (
                mock.patch.object(clean, "SCRATCH_PARENT", alias),
                mock.patch.object(sys, "argv", ["det111-clean-v1.py", "--prepare-parent"]),
            ):
                with self.assertRaises(SystemExit) as exit_result:
                    clean.main()
            self.assertEqual(exit_result.exception.code, 1)
            self.assertEqual(list(real.iterdir()), [])

    def test_fixture_creation_and_cleanup_use_validated_parent(self):
        with tempfile.TemporaryDirectory(dir="/var/tmp") as d:
            parent = Path(d) / "det111-nl"
            with mock.patch.object(clean, "SCRATCH_PARENT", parent):
                root = clean.make_fixture()
                self.assertEqual(root.parent, parent)
                self.assertEqual(len(root.name), len("det111gen-tmp.XXXXXX"))
                self.assertEqual(root.stat().st_mode & 0o777, 0o700)
                (root / "fixture").write_text("data")
                self.assertEqual(clean.clean_fixture(root), 1)
                self.assertFalse(root.exists())

    def test_fixture_name_collision_never_reuses_an_existing_directory(self):
        with tempfile.TemporaryDirectory(dir="/var/tmp") as d:
            parent = Path(d) / "det111-nl"
            parent.mkdir()
            existing = parent / "det111gen-tmp.abcdef"
            existing.mkdir()
            sentinel = existing / "keep"
            sentinel.write_text("keep")
            with (
                mock.patch.object(clean, "SCRATCH_PARENT", parent),
                mock.patch.object(clean.secrets, "token_hex", side_effect=["abcdef", "123456"]),
            ):
                new_root = clean.make_fixture()
                self.assertEqual(new_root.name, "det111gen-tmp.123456")
                self.assertEqual(sentinel.read_text(), "keep")
                clean.clean_fixture(new_root)

    def test_unsafe_intermediate_owner_and_mode_are_refused(self):
        with tempfile.TemporaryDirectory(dir="/var/tmp") as d:
            base = Path(d)
            parent = base / "det111-nl"
            parent.mkdir()
            with mock.patch.object(clean, "SCRATCH_PARENT", parent):
                base.chmod(0o777)
                try:
                    with self.assertRaisesRegex(ValueError, f"unsafe scratch path component: {base}"):
                        clean.open_scratch_parent()
                finally:
                    base.chmod(0o700)
                with mock.patch.object(clean.os, "geteuid", return_value=os.geteuid() + 1):
                    with self.assertRaisesRegex(ValueError, f"unsafe scratch path component: {base}"):
                        clean.open_scratch_parent()

    def test_unsafe_fixture_root_owner_and_mode_are_refused(self):
        with tempfile.TemporaryDirectory(dir="/var/tmp") as d:
            parent = Path(d) / "det111-nl"
            parent.mkdir()
            root = parent / "det111gen-tmp.abcdef"
            root.mkdir()
            sentinel = root / "keep"
            sentinel.write_text("keep")
            with mock.patch.object(clean, "SCRATCH_PARENT", parent):
                root.chmod(0o777)
                try:
                    with self.assertRaisesRegex(ValueError, "private real directory owned by this user"):
                        clean.clean_fixture(root)
                finally:
                    root.chmod(0o700)

                def open_parent_with_real_owner():
                    return os.open(parent, clean.DIR_FLAGS)

                with (
                    mock.patch.object(clean, "open_scratch_parent", side_effect=open_parent_with_real_owner),
                    mock.patch.object(clean.os, "geteuid", return_value=os.geteuid() + 1),
                ):
                    with self.assertRaisesRegex(ValueError, "private real directory owned by this user"):
                        clean.clean_fixture(root)
            self.assertEqual(sentinel.read_text(), "keep")

    def test_cleanup_refuses_linked_output_and_owned_name_directory(self):
        with tempfile.TemporaryDirectory() as d:
            base = Path(d)
            outside = base / "outside"
            outside.mkdir()
            sentinel = outside / "rows-0.txt"
            sentinel.write_text("keep")
            alias = base / "out-link"
            alias.symlink_to(outside, target_is_directory=True)
            with self.assertRaisesRegex(ValueError, "output must be a real directory"):
                clean.clean_output(alias, True)
            self.assertEqual(sentinel.read_text(), "keep")
            out = base / "out"
            out.mkdir()
            (out / "rows-0.txt").mkdir()
            with self.assertRaisesRegex(ValueError, "refusing directory in output"):
                clean.clean_output(out, False)
            self.assertTrue((out / "rows-0.txt").is_dir())

    def test_runner_failure_keeps_preexisting_generation_files(self):
        with tempfile.TemporaryDirectory() as d:
            out = Path(d)
            for name in (
                "rows-0.txt",
                "rows.txt",
                "meta.tsv",
                "skipped.txt",
                "stamp.txt",
                "kit.txt",
                "noloss-ref.tsv",
                "props.txt",
                "props.tsv",
            ):
                (out / name).write_text(name)
            self.assertEqual(clean.clean_output(out, False, runner_failed=True), 5)
            self.assertEqual(
                {p.name for p in out.iterdir()},
                {"kit.txt", "noloss-ref.tsv", "props.txt", "props.tsv", "DET111GEN.FAIL"},
            )
            self.assertEqual((out / "kit.txt").read_text(), "kit.txt")

    def test_interrupt_ignores_finished_shard_and_waits_for_active(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            bindir = root / "bin"
            bindir.mkdir()
            out = root / "out"
            fake_test = root / "gw.test"
            fake_test.write_text(
                "#!/usr/bin/env python3\n"
                "import os, time\n"
                "with open(os.environ['DET111_OUT'], 'w') as f: f.write('partial\\n')\n"
                "if os.environ['DET111_SHARD'].startswith('0/'): raise SystemExit(0)\n"
                "time.sleep(60)\n"
            )
            fake_test.chmod(0o700)
            fake_go = bindir / "go"
            fake_go.write_text(
                '#!/bin/sh\nwhile [ "$#" -gt 0 ]; do\n'
                '  if [ "$1" = -o ]; then shift; cp "$DET111_FAKE_TEST" "$1"; exit $?; fi\n'
                "  shift\ndone\nexit 2\n"
            )
            fake_go.chmod(0o700)
            env = {**os.environ, "PATH": str(bindir) + os.pathsep + os.environ["PATH"]}
            env.update(DET111_BUILD_SCRATCH=str(root / "build"), DET111_FAKE_TEST=str(fake_test))
            script = Path(__file__).with_name("det111-run-v5.sh")
            repo = Path(__file__).parents[3]
            proc = subprocess.Popen(
                ["bash", str(script), str(out), "2"],
                cwd=repo,
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
            )
            test_pids = []
            peer = None
            try:
                deadline = time.monotonic() + 15
                while time.monotonic() < deadline:
                    finished = out / "donepid-0" if (out / "donepid-0").exists() else out / "pid-0"
                    active = out / "pid-1"
                    if (out / "rc-0").exists() and finished.exists() and active.exists():
                        test_pids = [int(finished.read_text()), int(active.read_text())]
                        break
                    time.sleep(0.05)
                self.assertEqual(len(test_pids), 2, "fake shard processes did not start")
                peer_env = {**env, "DET111_OUT": str(root / "peer" / "rows-2.txt")}
                peer = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"], env=peer_env)
                peer_token = b"DET111_OUT=" + bytes(peer_env["DET111_OUT"], "utf-8")
                deadline = time.monotonic() + 2
                while time.monotonic() < deadline:
                    if peer_token in (Path("/proc") / str(peer.pid) / "environ").read_bytes():
                        break
                    time.sleep(0.01)
                else:
                    self.fail("peer process did not start")
                (out / "pid-2").write_text(f"{peer.pid}\n")
                proc.send_signal(signal.SIGTERM)
                output, _ = proc.communicate(timeout=20)
                self.assertEqual(proc.returncode, 143, output)
                self.assertIsNone(peer.poll(), "TERM reached a peer process")
                self.assertEqual(finished.name, "donepid-0", "completed shard PID remained active")
                self.assertEqual({p.name for p in out.iterdir()}, {"DET111GEN.FAIL", "log-0.txt", "log-1.txt"})
                for pid in test_pids[1:]:
                    with self.assertRaises(ProcessLookupError):
                        os.kill(pid, 0)
            finally:
                if peer is not None and peer.poll() is None:
                    peer.terminate()
                    peer.wait(timeout=20)
                if proc.poll() is None:
                    proc.terminate()
                    proc.communicate(timeout=20)
                for pid in test_pids:
                    try:
                        environ = (Path("/proc") / str(pid) / "environ").read_bytes()
                        if b"DET111_OUT=" + bytes(str(out), "utf-8") in environ:
                            os.kill(pid, signal.SIGTERM)
                    except (FileNotFoundError, ProcessLookupError, PermissionError):
                        pass

    def test_success_keeps_merged_rows_and_logs(self):
        with tempfile.TemporaryDirectory() as d:
            out = Path(d)
            for name in (
                "rows-0.txt",
                "rows-0.txt.meta",
                "rows-0.txt.skipped",
                "rc-0",
                "pid-0",
                "donepid-0",
                "raw-0.txt",
                "rows.txt.unsorted",
                "rows.txt.tmp",
                "meta.tsv.tmp",
                "skipped.txt.tmp",
                "rows.txt",
                "meta.tsv",
                "skipped.txt",
                "kit.txt",
                "log-0.txt",
            ):
                (out / name).write_text("x")
            self.assertEqual(clean.clean_output(out, False), 11)
            self.assertEqual(
                {p.name for p in out.iterdir()}, {"rows.txt", "meta.tsv", "skipped.txt", "kit.txt", "log-0.txt"}
            )

    def test_failed_run_leaves_no_reference_shaped_rows(self):
        with tempfile.TemporaryDirectory() as d:
            out = Path(d)
            for name in (
                "rows-0.txt",
                "rows.txt",
                "meta.tsv",
                "skipped.txt",
                "kit.txt",
                "stamp.txt",
                "noloss-ref.tsv",
                "props.txt",
                "props.tsv",
                "run.log",
                "log-0.txt",
            ):
                (out / name).write_text("x")
            self.assertEqual(clean.clean_output(out, True, True), 9)
            self.assertTrue((out / "rows.txt").exists())
            clean.clean_output(out, True)
            self.assertEqual({p.name for p in out.iterdir()}, {"run.log", "log-0.txt", "DET111GEN.FAIL"})

    def test_fixture_removes_only_private_tree(self):
        parent = Path("/var/tmp/det111-nl")
        parent.mkdir(exist_ok=True)
        with tempfile.TemporaryDirectory() as external:
            outside = Path(external) / "keep"
            outside.write_text("keep")
            outside_dir = Path(external) / "directory"
            outside_dir.mkdir()
            (outside_dir / "sentinel").write_text("keep")
            root = parent / f"det111gen-tmp.{uuid.uuid4().hex[:8]}"
            root.mkdir()
            self.addCleanup(clean.clean_fixture, root)
            nested = root / "nested"
            nested.mkdir()
            (nested / "large-fixture").write_text("fixture")
            (nested / "outside-link").symlink_to(outside)
            (nested / "outside-dir-link").symlink_to(outside_dir, target_is_directory=True)
            self.assertEqual(clean.clean_fixture(root, True), 4)
            self.assertTrue(root.exists())
            clean.clean_fixture(root)
            self.assertFalse(root.exists())
            self.assertEqual(outside.read_text(), "keep")
            self.assertEqual((outside_dir / "sentinel").read_text(), "keep")
            with self.assertRaises(ValueError):
                clean.clean_fixture(Path(external))


if __name__ == "__main__":
    unittest.main()
