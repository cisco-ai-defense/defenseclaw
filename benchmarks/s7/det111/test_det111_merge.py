"""Shard corruption must prevent DET111 from publishing a merged run."""

import importlib.util
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

MODULE = Path(__file__).with_name("det111-merge-v1.py")
ROOT = MODULE.parents[3]
SPEC = importlib.util.spec_from_file_location("det111_merge", MODULE)
MERGE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MERGE)


def shard(out, k, body, count=1):
    (out / f"rows-{k}.txt").write_text(body + f"#DET111_TRAILER rows=1 lines={count} errors=0 shard={k}/2\n")
    (out / f"rows-{k}.txt.meta").write_text(f"key-{k}\trole\n")
    (out / f"log-{k}.txt").write_text(f"DET111_ROWS=1 LINES={count} ERRORS=0\n")
    (out / f"rc-{k}").write_text("0\n")


class MergeTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.out = Path(self.temp.name)

    def test_complete_shards(self):
        shard(self.out, 0, "key-0|strict|hook-cc|allow NONE \n")
        shard(self.out, 1, "key-1|strict|hook-cc|block HIGH rule\n")
        self.assertEqual(MERGE.merge(self.out, 2), (2, 2, 0, 0))
        self.assertEqual(
            (self.out / "rows.txt.tmp").read_text().splitlines(),
            [
                "key-0|strict|hook-cc|allow NONE ",
                "key-1|strict|hook-cc|block HIGH rule",
            ],
        )
        self.assertFalse((self.out / "rows.txt").exists())

    def test_truncated_and_glued_shards(self):
        shard(self.out, 0, "key-0|strict|hook-cc|allow NONE \n")
        shard(self.out, 1, "key-1|strict|hook-cc|allow NONE \n")
        path = self.out / "rows-1.txt"
        original = path.read_text()
        for corrupt in (
            original.replace("key-1|strict|hook-cc|allow NONE \n", ""),
            original.replace("hook-cc|allow NONE \n", "hook-cc|allow NONE key-2|strict|hook-cc|allow NONE \n"),
            original.replace("hook-cc", "bad route"),
        ):
            path.write_text(corrupt)
            self.assertGreater(MERGE.merge(self.out, 2)[3], 0)
            self.assertFalse((self.out / "rows.txt").exists())

    def test_duplicate_cell_with_matching_counts(self):
        shard(
            self.out,
            0,
            "key-0|strict|hook-cc|allow NONE \nkey-0|strict|hook-cc|block HIGH rule\n",
            count=2,
        )
        shard(self.out, 1, "key-1|strict|hook-cc|allow NONE \n")
        self.assertGreater(MERGE.merge(self.out, 2)[3], 0)
        self.assertFalse((self.out / "rows.txt").exists())

    def test_probe_status_and_count_line(self):
        shard(self.out, 0, "key-0|strict|hook-cc|allow NONE \n")
        shard(self.out, 1, "key-1|strict|hook-cc|allow NONE \n")
        for rc, log in (
            ("1\n", "DET111_ROWS=1 LINES=1 ERRORS=0\n"),
            ("0\n", ""),
            ("0\n", "DET111_ROWS=1 LINES=1 ERRORS=0\n" * 2),
        ):
            (self.out / "rc-1").write_text(rc)
            (self.out / "log-1.txt").write_text(log)
            self.assertGreater(MERGE.merge(self.out, 2)[3], 0)
            self.assertFalse((self.out / "rows.txt").exists())

    def test_trailer_and_meta_counts(self):
        shard(self.out, 0, "key-0|strict|hook-cc|allow NONE \n")
        shard(self.out, 1, "key-1|strict|hook-cc|allow NONE \n")
        path = self.out / "rows-1.txt"
        original = path.read_text()
        for corrupt in (
            "key-1|strict|hook-cc|allow NONE \n",
            original.replace("lines=1", "lines=2"),
            original.replace("shard=1/2", "shard=0/2"),
        ):
            path.write_text(corrupt)
            self.assertGreater(MERGE.merge(self.out, 2)[3], 0)
            self.assertFalse((self.out / "rows.txt").exists())
        path.write_text(original)
        (self.out / "rows-1.txt.meta").write_text("")
        self.assertGreater(MERGE.merge(self.out, 2)[3], 0)
        self.assertFalse((self.out / "rows.txt").exists())

    def test_invalid_verdict_grammar(self):
        shard(self.out, 0, "key-0|strict|hook-cc|allow NONE \n")
        path = self.out / "rows-1.txt"
        for verdict in ("junk HIGH rule", "allow UNKNOWN rule", "allow HI\x00GH rule", "allow HIGH rule\r"):
            shard(self.out, 1, f"key-1|strict|hook-cc|{verdict}\n")
            self.assertGreater(MERGE.merge(self.out, 2)[3], 0)
            self.assertFalse((self.out / "rows.txt").exists())
        self.assertTrue(path.exists())

    def test_short_sort_output(self):
        shard(self.out, 0, "key-0|strict|hook-cc|allow NONE \n")
        shard(self.out, 1, "key-1|strict|hook-cc|allow NONE \n")

        def short_sort(*args, stdout, **kwargs):
            stdout.write(b"key-0|strict|hook-cc|allow NONE \n")

        with mock.patch.object(MERGE.subprocess, "run", side_effect=short_sort):
            self.assertGreater(MERGE.merge(self.out, 2)[3], 0)
        self.assertFalse((self.out / "rows.txt").exists())

    def test_extra_meta_never_publishes_rows(self):
        bindir = self.out / "bin"
        bindir.mkdir()
        fakego = bindir / "go"
        fakego.write_text("""#!/bin/sh
test "$1" = test || exit 2
out=
while [ "$#" -gt 0 ]; do
  if [ "$1" = -o ]; then shift; out=$1; break; fi
  shift
done
test -n "$out" || exit 2
cat > "$out" <<'SH'
#!/bin/sh
k=${DET111_SHARD%%/*}; n=${DET111_SHARD#*/}
printf 'key-%s|strict|hook-cc|allow NONE \\n#DET111_TRAILER rows=1 lines=1 errors=0 shard=%s/%s\\n' "$k" "$k" "$n" > "$DET111_OUT"
printf 'key-%s\\trole\\n' "$k" > "$DET111_OUT.meta"
if [ "$k" = 0 ]; then printf 'extra\\trole\\n' > "$(dirname "$DET111_OUT")/rows-extra.txt.meta"; fi
printf 'DET111_ROWS=1 LINES=1 ERRORS=0\\n'
SH
chmod +x "$out"
""")
        fakego.chmod(0o755)
        out = self.out / "run"
        env = {
            **os.environ,
            "PATH": str(bindir) + os.pathsep + os.environ["PATH"],
            "DET111_BUILD_SCRATCH": str(self.out / "scratch"),
        }
        run = subprocess.run(
            ["bash", "benchmarks/s7/det111/det111-run-v5.sh", str(out), "2"],
            cwd=ROOT,
            env=env,
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertEqual(run.returncode, 1, run.stdout + run.stderr)
        self.assertIn("bad=1", run.stdout)
        self.assertFalse((out / "rows.txt").exists())
        self.assertEqual({p.name for p in out.iterdir()}, {"log-0.txt", "log-1.txt", "DET111GEN.FAIL"})

    def test_gen_rejects_stale_output_before_restamping(self):
        indir = self.out / "in"
        indir.mkdir()
        out = self.out / "old-run"
        out.mkdir()
        (out / "rows.txt").write_text("old rows\n")
        (out / "meta.tsv").write_text("old meta\n")
        (out / "kit.txt").write_text("kit=old sha=old dirty=0\n")

        def run_gen(target):
            return subprocess.run(
                ["bash", "benchmarks/s7/det111/det111-gen-v1.sh", str(indir), str(target), "2"],
                cwd=ROOT,
                capture_output=True,
                text=True,
                timeout=30,
            )

        rejected = run_gen(out)
        self.assertEqual(rejected.returncode, 2, rejected.stdout + rejected.stderr)
        self.assertIn("output directory must be new or empty", rejected.stderr)
        self.assertEqual((out / "kit.txt").read_text(), "kit=old sha=old dirty=0\n")
        self.assertEqual((out / "rows.txt").read_text(), "old rows\n")
        self.assertFalse((out / "run.log").exists())

        empty = self.out / "empty-run"
        empty.mkdir()
        allowed = run_gen(empty)
        self.assertEqual(allowed.returncode, 2, allowed.stdout + allowed.stderr)
        self.assertIn("inputs in", allowed.stdout + allowed.stderr)
        self.assertNotIn("output directory must be new or empty", allowed.stderr)


if __name__ == "__main__":
    unittest.main()
