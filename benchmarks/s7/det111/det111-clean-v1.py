#!/usr/bin/env python3
"""Remove only artifacts owned by one DET111 generation run."""

import argparse
import os
import re
from pathlib import Path

SHARD = re.compile(r"(?:rows-[A-Za-z0-9_-]+\.txt(?:\.meta|\.skipped)?|rc-\d+|(?:done)?pid-\d+|raw-\d+\.txt)")
TEMP = {"rows.txt.unsorted", "rows.txt.tmp", "meta.tsv.tmp", "skipped.txt.tmp"}
FAILED = {"rows.txt", "meta.tsv", "skipped.txt", "kit.txt", "stamp.txt", "props.txt", "props.tsv"}


def owned_files(out: Path, failed: bool) -> list[Path]:
    if out.is_symlink() or not out.is_dir():
        raise ValueError("output must be a real directory")
    return [
        p
        for p in out.iterdir()
        if SHARD.fullmatch(p.name) or p.name in TEMP or (failed and (p.name in FAILED or p.name.startswith("noloss-")))
    ]


def clean_output(out: Path, failed: bool, dry_run: bool = False) -> int:
    paths = owned_files(out, failed)
    for path in paths:
        if path.is_dir() and not path.is_symlink():
            raise ValueError(f"refusing directory in output: {path.name}")
        if not dry_run:
            path.unlink()
    if failed and not dry_run:
        (out / "DET111GEN.FAIL").write_text("generation incomplete or merge failed\n")
    return len(paths)


def clean_fixture(root: Path, dry_run: bool = False) -> int:
    parent = Path("/var/tmp/det111-nl")
    if root.parent != parent or not re.fullmatch(r"det111gen-tmp\.[A-Za-z0-9]+", root.name):
        raise ValueError("fixture path is outside the private DET111 generation directory")
    if root.is_symlink():
        raise ValueError("fixture root must be a real directory")
    if not root.exists():
        return 0
    count = 0
    for current, dirs, files in os.walk(root, topdown=False, followlinks=False):
        for name in files:
            path = Path(current) / name
            if not dry_run:
                path.unlink()
            count += 1
        for name in dirs:
            path = Path(current) / name
            if not dry_run:
                if path.is_symlink():
                    path.unlink()
                else:
                    path.rmdir()
            count += 1
    if not dry_run:
        root.rmdir()
    return count


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--fixture", type=Path)
    ap.add_argument("--failed", action="store_true")
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args()
    try:
        count = clean_output(args.out, args.failed, args.dry_run)
        if args.fixture:
            count += clean_fixture(args.fixture, args.dry_run)
    except (OSError, ValueError) as exc:
        ap.exit(1, f"DET111_CLEAN FAIL {exc}\n")
    print(f"DET111_CLEAN files={count} failed={int(args.failed)} dry_run={int(args.dry_run)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
