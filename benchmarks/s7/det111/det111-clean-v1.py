#!/usr/bin/env python3
"""Remove only artifacts owned by one DET111 generation run."""

import argparse
import os
import re
import secrets
import stat
from pathlib import Path

SHARD = re.compile(r"(?:rows-[A-Za-z0-9_-]+\.txt(?:\.meta|\.skipped)?|rc-\d+|(?:done)?pid-\d+|raw-\d+\.txt)")
TEMP = {"rows.txt.unsorted", "rows.txt.tmp", "meta.tsv.tmp", "skipped.txt.tmp"}
RUNNER_FAILED = {"rows.txt", "meta.tsv", "skipped.txt", "stamp.txt"}
GEN_FAILED = RUNNER_FAILED | {"kit.txt", "props.txt", "props.tsv"}
SCRATCH_PARENT = Path("/var/tmp/det111-nl")
DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW


def open_scratch_parent(create: bool = False) -> int:
    """Open every path component without following links, then check ownership."""
    parent = SCRATCH_PARENT
    if not parent.is_absolute():
        raise ValueError("scratch parent must be absolute")
    fd = os.open("/", DIR_FLAGS)
    try:
        root = os.lstat("/")
        opened = os.fstat(fd)
        if (
            not stat.S_ISDIR(root.st_mode)
            or root.st_uid != 0
            or (root.st_dev, root.st_ino) != (opened.st_dev, opened.st_ino)
            or root.st_mode & 0o022
        ):
            raise ValueError("unsafe scratch path component /")
        current = Path("/")
        for index, name in enumerate(parent.parts[1:]):
            final = index == len(parent.parts) - 2
            current /= name
            try:
                entry = os.stat(name, dir_fd=fd, follow_symlinks=False)
            except FileNotFoundError:
                if not (final and create):
                    raise ValueError(f"scratch path component missing: {current}") from None
                os.mkdir(name, 0o700, dir_fd=fd)
                entry = os.stat(name, dir_fd=fd, follow_symlinks=False)
            if not stat.S_ISDIR(entry.st_mode):
                raise ValueError(f"scratch path component is not a real directory: {current}")
            if final:
                if entry.st_uid != os.geteuid() or entry.st_mode & 0o022:
                    raise ValueError(
                        f"scratch parent must be owned by this user and not group/world-writable: {current}"
                    )
            elif entry.st_uid not in (0, os.geteuid()) or (
                entry.st_mode & 0o022
                and not (current == Path("/var/tmp") and entry.st_uid == 0 and entry.st_mode & stat.S_ISVTX)
            ):
                raise ValueError(f"unsafe scratch path component: {current}")
            next_fd = os.open(name, DIR_FLAGS, dir_fd=fd)
            opened = os.fstat(next_fd)
            if (entry.st_dev, entry.st_ino) != (opened.st_dev, opened.st_ino):
                os.close(next_fd)
                raise ValueError(f"scratch path changed during inspection: {current}")
            os.close(fd)
            fd = next_fd
        return fd
    except BaseException:
        os.close(fd)
        raise


def make_fixture() -> Path:
    parent_fd = open_scratch_parent(create=True)
    try:
        for _ in range(100):
            name = f"det111gen-tmp.{secrets.token_hex(3)}"
            try:
                os.mkdir(name, 0o700, dir_fd=parent_fd)
                return SCRATCH_PARENT / name
            except FileExistsError:
                continue
        raise ValueError("cannot allocate a private fixture directory")
    finally:
        os.close(parent_fd)


def owned_files(out: Path, failed: bool, runner_failed: bool = False) -> list[Path]:
    if out.is_symlink() or not out.is_dir():
        raise ValueError("output must be a real directory")
    failed_files = GEN_FAILED if failed else RUNNER_FAILED if runner_failed else set()
    return [
        p
        for p in out.iterdir()
        if SHARD.fullmatch(p.name)
        or p.name in TEMP
        or p.name in failed_files
        or (failed and p.name.startswith("noloss-"))
    ]


def clean_output(out: Path, failed: bool, dry_run: bool = False, runner_failed: bool = False) -> int:
    paths = owned_files(out, failed, runner_failed)
    for path in paths:
        if path.is_dir() and not path.is_symlink():
            raise ValueError(f"refusing directory in output: {path.name}")
        if not dry_run:
            path.unlink()
    if (failed or runner_failed) and not dry_run:
        (out / "DET111GEN.FAIL").write_text("generation incomplete or merge failed\n")
    return len(paths)


def clean_fixture(root: Path, dry_run: bool = False) -> int:
    if root.parent != SCRATCH_PARENT or not re.fullmatch(r"det111gen-tmp\.[A-Za-z0-9]+", root.name):
        raise ValueError("fixture path is outside the private DET111 generation directory")
    parent_fd = open_scratch_parent()
    try:
        try:
            entry = os.stat(root.name, dir_fd=parent_fd, follow_symlinks=False)
        except FileNotFoundError:
            return 0
        if not stat.S_ISDIR(entry.st_mode) or entry.st_uid != os.geteuid() or entry.st_mode & 0o022:
            raise ValueError("fixture root must be a private real directory owned by this user")
        root_fd = os.open(root.name, DIR_FLAGS, dir_fd=parent_fd)
        try:
            opened = os.fstat(root_fd)
            identity = (opened.st_dev, opened.st_ino)
            if identity != (entry.st_dev, entry.st_ino):
                raise ValueError("fixture root changed during inspection")
            count = 0
            for _, dirs, files, walk_fd in os.fwalk(".", topdown=False, follow_symlinks=False, dir_fd=root_fd):
                for name in files:
                    if not dry_run:
                        os.unlink(name, dir_fd=walk_fd)
                    count += 1
                for name in dirs:
                    child = os.stat(name, dir_fd=walk_fd, follow_symlinks=False)
                    if not dry_run:
                        if stat.S_ISDIR(child.st_mode):
                            os.rmdir(name, dir_fd=walk_fd)
                        else:
                            os.unlink(name, dir_fd=walk_fd)
                    count += 1
            if not dry_run:
                after = os.stat(root.name, dir_fd=parent_fd, follow_symlinks=False)
                if (after.st_dev, after.st_ino) != identity:
                    raise ValueError("fixture root changed before removal")
                os.rmdir(root.name, dir_fd=parent_fd)
            return count
        finally:
            os.close(root_fd)
    finally:
        os.close(parent_fd)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    mode = ap.add_mutually_exclusive_group()
    mode.add_argument("--prepare-parent", action="store_true")
    mode.add_argument("--make-fixture", action="store_true")
    ap.add_argument("--out", type=Path)
    ap.add_argument("--fixture", type=Path)
    failure = ap.add_mutually_exclusive_group()
    failure.add_argument("--failed", action="store_true")
    failure.add_argument("--runner-failed", action="store_true")
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args()
    try:
        if args.prepare_parent or args.make_fixture:
            if args.out or args.fixture or args.failed or args.runner_failed or args.dry_run:
                ap.error("parent preparation cannot be combined with cleanup options")
            if args.make_fixture:
                print(make_fixture())
            else:
                fd = open_scratch_parent(create=True)
                os.close(fd)
                print("DET111_SCRATCH parent=ok")
            return 0
        if args.out is None:
            ap.error("--out is required for cleanup")
        if args.runner_failed and args.fixture:
            ap.error("--runner-failed cannot clean a generation fixture")
        if args.fixture:
            fd = open_scratch_parent()
            os.close(fd)
        count = clean_output(args.out, args.failed, args.dry_run, args.runner_failed)
        if args.fixture:
            count += clean_fixture(args.fixture, args.dry_run)
    except (OSError, ValueError) as exc:
        ap.exit(1, f"DET111_CLEAN FAIL {exc}\n")
    print(f"DET111_CLEAN files={count} failed={int(args.failed or args.runner_failed)} dry_run={int(args.dry_run)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
