"""The generator retains only checked output and its logs."""

import importlib.util
import tempfile
import unittest
from pathlib import Path

MODULE = Path(__file__).with_name("det111-clean-v1.py")
SPEC = importlib.util.spec_from_file_location("det111_clean", MODULE)
clean = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(clean)


class CleanTest(unittest.TestCase):
    def test_success_keeps_merged_rows_and_logs(self):
        with tempfile.TemporaryDirectory() as d:
            out = Path(d)
            for name in (
                "rows-0.txt",
                "rows-0.txt.meta",
                "rows-0.txt.skipped",
                "rc-0",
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
            self.assertEqual(clean.clean_output(out, False), 8)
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
