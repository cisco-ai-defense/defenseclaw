#!/usr/bin/env python3
# Copyright 2026 Cisco Systems, Inc. and its affiliates
# SPDX-License-Identifier: Apache-2.0

"""Write the release GoReleaser config cut down to one package and one target.

The CI install lanes install only the linux/amd64 deb and rpm of the
defenseclaw-enterprise nfpm. A snapshot of the whole .goreleaser.yaml
cross-compiles every release target first (darwin, windows, linux/arm64:
about 640 s of the 13-minute Enterprise Install Lane Assets job, CI run
46376362360). This keeps, from the release config itself, the nfpm entry,
the builds it packages (each with its own flags, ldflags, env and hooks,
unchanged) limited to the one target, the before hooks and the checksum,
and drops what the lane never reads (archives, SBOMs, changelog, release).
It fails when the nfpm or a build it names is missing, or when a build
does not make the target in the release config, so the lane never packages
something the release would not.

  scripts/goreleaser_ci_subset.py --nfpm defenseclaw-enterprise --target linux/amd64 --out cfg.yaml
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
KEEP_TOP = ("version", "project_name", "before", "checksum")


def build_targets(build: dict) -> set[tuple[str, str]]:
    """The (goos, goarch) pairs a GoReleaser build makes."""
    ignored = {(entry.get("goos"), entry.get("goarch")) for entry in build.get("ignore") or []}
    return {
        (goos, goarch)
        for goos in build.get("goos") or []
        for goarch in build.get("goarch") or []
        if (goos, goarch) not in ignored and (goos, None) not in ignored and (None, goarch) not in ignored
    }


def subset(config: dict, nfpm_id: str, goos: str, goarch: str) -> dict:
    nfpms = [entry for entry in config.get("nfpms") or [] if entry.get("id") == nfpm_id]
    if len(nfpms) != 1:
        raise ValueError(f"nfpm {nfpm_id!r}: found {len(nfpms)} entries, want 1")
    nfpm = nfpms[0]
    ids = list(nfpm.get("ids") or [])
    if not ids:
        raise ValueError(f"nfpm {nfpm_id!r} names no builds")
    builds = {build.get("id"): build for build in config.get("builds") or []}
    kept = []
    for build_id in ids:
        build = builds.get(build_id)
        if build is None:
            raise ValueError(f"nfpm {nfpm_id!r} packages build {build_id!r}, which the config does not define")
        if (goos, goarch) not in build_targets(build):
            raise ValueError(f"build {build_id!r} does not make {goos}/{goarch} in the release config")
        build = dict(build)
        build["goos"], build["goarch"] = [goos], [goarch]
        build.pop("ignore", None)
        kept.append(build)
    out = {key: config[key] for key in KEEP_TOP if key in config}
    out["builds"] = kept
    out["nfpms"] = [nfpm]
    return out


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--config", type=Path, default=ROOT / ".goreleaser.yaml")
    parser.add_argument("--nfpm", required=True, help="the nfpms[].id to keep")
    parser.add_argument("--target", required=True, help="goos/goarch, for example linux/amd64")
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    goos, sep, goarch = args.target.partition("/")
    if not sep or not goos or not goarch:
        parser.error("--target must be goos/goarch")
    config = yaml.safe_load(args.config.read_text(encoding="utf-8"))
    try:
        cut = subset(config, args.nfpm, goos, goarch)
    except ValueError as err:
        print(f"goreleaser_ci_subset: {err}", file=sys.stderr)
        return 1
    args.out.write_text(yaml.safe_dump(cut, sort_keys=False), encoding="utf-8")
    print(f"{args.out}: {len(cut['builds'])} builds for {goos}/{goarch}, nfpm {args.nfpm}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
