"""Shard corruption must prevent DET111 from publishing a merged run."""

import importlib.util
import tempfile
import unittest
from pathlib import Path

MODULE = Path(__file__).with_name("det111-merge-v1.py")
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
            (self.out / "rows.txt").read_text().splitlines(),
            [
                "key-0|strict|hook-cc|allow NONE ",
                "key-1|strict|hook-cc|block HIGH rule",
            ],
        )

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


if __name__ == "__main__":
    unittest.main()
