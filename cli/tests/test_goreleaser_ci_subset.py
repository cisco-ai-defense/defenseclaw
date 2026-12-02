# Copyright 2026 Cisco Systems, Inc. and its affiliates
# SPDX-License-Identifier: Apache-2.0

"""scripts/goreleaser_ci_subset.py: the Enterprise Install Lane Assets config is the release config cut down.

The lanes install the linux/amd64 defenseclaw-enterprise deb and rpm built from a
subset of .goreleaser.yaml. The subset must keep the release's own nfpm entry and
builds (only the target narrowed) and refuse to write a config when the release
config would not make that package.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest
import yaml

import scripts.goreleaser_ci_subset as subset_script
from scripts.goreleaser_ci_subset import build_targets, subset

ROOT = Path(__file__).resolve().parents[2]
NFPM = "defenseclaw-enterprise"


def _release_config() -> dict:
    return yaml.safe_load((ROOT / ".goreleaser.yaml").read_text(encoding="utf-8"))


def _config(**nfpm) -> dict:
    return {
        "version": 2,
        "project_name": "p",
        "before": {"hooks": ["make x"]},
        "checksum": {"name_template": "sums.txt"},
        "archives": [{"id": "a"}],
        "builds": [
            {"id": "one", "goos": ["linux", "darwin"], "goarch": ["amd64", "arm64"], "ldflags": ["-s"]},
            {"id": "two", "goos": ["linux"], "goarch": ["amd64"], "ignore": [{"goos": "linux", "goarch": "arm64"}]},
            {"id": "mac", "goos": ["darwin"], "goarch": ["arm64"]},
        ],
        "nfpms": [{"id": "pkg", "ids": ["one", "two"], "formats": ["deb", "rpm"], **nfpm}],
    }


def test_release_subset_keeps_the_release_nfpm_and_builds_but_for_the_target() -> None:
    config = _release_config()
    cut = subset(config, NFPM, "linux", "amd64")
    nfpm = next(entry for entry in config["nfpms"] if entry["id"] == NFPM)
    assert cut["nfpms"] == [nfpm]
    builds = {build["id"]: build for build in config["builds"]}
    assert [build["id"] for build in cut["builds"]] == list(nfpm["ids"])
    for build in cut["builds"]:
        release = builds[build["id"]]
        assert ("linux", "amd64") in build_targets(release), build["id"]
        assert build["goos"] == ["linux"] and build["goarch"] == ["amd64"] and "ignore" not in build
        rest = {key: value for key, value in release.items() if key not in ("goos", "goarch", "ignore")}
        assert {key: value for key, value in build.items() if key not in ("goos", "goarch")} == rest
    for key in ("version", "project_name", "before", "checksum"):
        if key in config:
            assert cut[key] == config[key], key
    assert set(cut) <= {"version", "project_name", "before", "checksum", "builds", "nfpms"}


def test_build_targets_drop_ignored_pairs() -> None:
    build = {
        "goos": ["linux", "darwin"],
        "goarch": ["amd64", "arm64"],
        "ignore": [{"goos": "darwin", "goarch": "amd64"}],
    }
    assert build_targets(build) == {("linux", "amd64"), ("linux", "arm64"), ("darwin", "arm64")}
    assert build_targets({"goos": ["linux"], "goarch": ["amd64"], "ignore": [{"goos": "linux"}]}) == set()
    assert build_targets({"goos": ["linux"], "goarch": ["amd64", "arm64"], "ignore": [{"goarch": "arm64"}]}) == {
        ("linux", "amd64")
    }


@pytest.mark.parametrize(
    ("change", "message"),
    [
        (lambda c: c.update(nfpms=[]), "found 0 entries"),
        (lambda c: c["nfpms"].append(dict(c["nfpms"][0])), "found 2 entries"),
        (lambda c: c["nfpms"][0].update(ids=[]), "names no builds"),
        (lambda c: c["nfpms"][0]["ids"].append("missing"), "which the config does not define"),
        (lambda c: c["nfpms"][0]["ids"].append("mac"), "does not make linux/amd64"),
        (lambda c: c["builds"][1]["ignore"].append({"goos": "linux", "goarch": "amd64"}), "does not make linux/amd64"),
    ],
)
def test_subset_refuses_a_package_the_release_would_not_make(change, message) -> None:
    config = _config()
    change(config)
    with pytest.raises(ValueError, match=message):
        subset(config, "pkg", "linux", "amd64")


def test_main_writes_the_subset_and_fails_closed(tmp_path: Path, monkeypatch, capsys) -> None:
    source = tmp_path / "goreleaser.yaml"
    source.write_text(yaml.safe_dump(_config()), encoding="utf-8")
    out = tmp_path / "lanes.yaml"
    argv = ["goreleaser_ci_subset.py", "--config", str(source), "--target", "linux/amd64", "--out", str(out)]
    monkeypatch.setattr(sys, "argv", [*argv, "--nfpm", "pkg"])
    assert subset_script.main() == 0
    written = yaml.safe_load(out.read_text(encoding="utf-8"))
    assert [build["id"] for build in written["builds"]] == ["one", "two"] and "archives" not in written

    out.unlink()
    monkeypatch.setattr(sys, "argv", [*argv, "--nfpm", "absent"])
    assert subset_script.main() == 1
    assert "nfpm 'absent': found 0 entries" in capsys.readouterr().err
    assert not out.exists()

    monkeypatch.setattr(sys, "argv", [*argv[:3], "--target", "linux", "--out", str(out), "--nfpm", "pkg"])
    with pytest.raises(SystemExit) as exit_info:
        subset_script.main()
    assert exit_info.value.code == 2
