"""The generator retains only checked output and its logs."""

import importlib.util
import os
import signal
import subprocess
import tempfile
import time
import unittest
from pathlib import Path

MODULE = Path(__file__).with_name("det111-clean-v1.py")
SPEC = importlib.util.spec_from_file_location("det111_clean", MODULE)
clean = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(clean)


class CleanTest(unittest.TestCase):
    def test_interrupt_waits_for_shards_before_cleanup(self):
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
            try:
                deadline = time.monotonic() + 15
                while time.monotonic() < deadline:
                    pids = list(out.glob("pid-*")) if out.exists() else []
                    if len(pids) == 2:
                        test_pids = [int(p.read_text()) for p in pids]
                        break
                    time.sleep(0.05)
                self.assertEqual(len(test_pids), 2, "fake shard processes did not start")
                proc.send_signal(signal.SIGTERM)
                output, _ = proc.communicate(timeout=20)
                self.assertEqual(proc.returncode, 143, output)
                self.assertEqual({p.name for p in out.iterdir()}, {"DET111GEN.FAIL", "log-0.txt", "log-1.txt"})
                for pid in test_pids:
                    with self.assertRaises(ProcessLookupError):
                        os.kill(pid, 0)
            finally:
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
            self.assertEqual(clean.clean_output(out, False), 10)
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
                "run.log",
                "log-0.txt",
            ):
                (out / name).write_text("x")
            self.assertEqual(clean.clean_output(out, True, True), 7)
            self.assertTrue((out / "rows.txt").exists())
            clean.clean_output(out, True)
            self.assertEqual({p.name for p in out.iterdir()}, {"run.log", "log-0.txt", "DET111GEN.FAIL"})

    def test_fixture_removes_only_private_tree(self):
        parent = Path("/var/tmp/det111-nl")
        parent.mkdir(exist_ok=True)
        with tempfile.TemporaryDirectory() as external:
            outside = Path(external) / "keep"
            outside.write_text("keep")
            root = Path(tempfile.mkdtemp(prefix="det111gen-tmp.", dir=parent))
            nested = root / "nested"
            nested.mkdir()
            (nested / "large-fixture").write_text("fixture")
            (nested / "outside-link").symlink_to(outside)
            self.assertEqual(clean.clean_fixture(root, True), 3)
            self.assertTrue(root.exists())
            clean.clean_fixture(root)
            self.assertFalse(root.exists())
            self.assertEqual(outside.read_text(), "keep")
            with self.assertRaises(ValueError):
                clean.clean_fixture(Path(external))


if __name__ == "__main__":
    unittest.main()
