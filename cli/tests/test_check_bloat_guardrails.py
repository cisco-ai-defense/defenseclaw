# Copyright 2026 Cisco Systems, Inc. and its affiliates
#
# SPDX-License-Identifier: Apache-2.0
"""Unit tests for scripts/check_bloat_guardrails.py (Section 5 guardrails)."""

from __future__ import annotations

import importlib.util
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def _load_module():
    spec = importlib.util.spec_from_file_location("check_bloat_guardrails", ROOT / "scripts/check_bloat_guardrails.py")
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_binary_size_cap_rejects_large_binaries_but_exempts_docs_videos(tmp_path: Path) -> None:
    mod = _load_module()

    video = tmp_path / "docs-site/public/videos/demo.mp4"
    video.parent.mkdir(parents=True)
    video.write_bytes(b"\x00" * (mod.MAX_BINARY_BYTES + 1024))

    fixture = tmp_path / "scripts/pwshoracle/fixture/pub.oracle.jsonl.gz"
    fixture.parent.mkdir(parents=True)
    fixture.write_bytes(b"\x1f\x8b\x00" + b"a" * (mod.MAX_BINARY_BYTES + 1024))

    bad = tmp_path / "assets/untracked_blob.bin"
    bad.parent.mkdir(parents=True)
    bad.write_bytes(b"\x00" * (mod.MAX_BINARY_BYTES + 1024))

    small = tmp_path / "assets/icon.png"
    small.write_bytes(b"\x89PNG\r\n\x1a\n" + b"\x00" * 100)

    # Large plain text file (> 1 MB) is not a binary and must not fail the binary cap.
    big_text = tmp_path / "data/big.json"
    big_text.parent.mkdir(parents=True)
    big_text.write_text("x" * (mod.MAX_BINARY_BYTES + 1024), encoding="utf-8")

    errors = mod.check_binary_size_cap(
        tmp_path,
        [
            "docs-site/public/videos/demo.mp4",
            "scripts/pwshoracle/fixture/pub.oracle.jsonl.gz",
            "assets/untracked_blob.bin",
            "assets/icon.png",
            "data/big.json",
        ],
    )
    assert len(errors) == 1
    assert "assets/untracked_blob.bin" in errors[0]


def test_no_new_single_gap_test_files() -> None:
    mod = _load_module()
    errors = mod.check_no_new_single_gap_tests(
        [
            "internal/gateway/gap9999_new_regression_test.go",
            "internal/gateway/stream_hold_gap1234_test.go",
            "cli/tests/test_cli_gap4321.py",
            "internal/gateway/table_driven_policy_test.go",
            "cli/tests/test_check_bloat_guardrails.py",
        ]
    )
    assert len(errors) == 3
    assert any("gap9999_new_regression_test.go" in e for e in errors)
    assert any("stream_hold_gap1234_test.go" in e for e in errors)
    assert any("test_cli_gap4321.py" in e for e in errors)


def test_file_size_ratchet_flags_large_new_prod_and_monolith_growth(tmp_path: Path) -> None:
    mod = _load_module()

    new_big = tmp_path / "internal/foo/big.go"
    new_big.parent.mkdir(parents=True)
    new_big.write_text("// line\n" * 1050, encoding="utf-8")

    new_test = tmp_path / "internal/foo/big_test.go"
    new_test.write_text("// line\n" * 1500, encoding="utf-8")

    monolith = tmp_path / "cli/defenseclaw/huge.py"
    monolith.parent.mkdir(parents=True)
    monolith.write_text("# line\n" * 2250, encoding="utf-8")

    errors, warnings = mod.check_file_size_ratchet(
        tmp_path,
        added_paths=["internal/foo/big.go", "internal/foo/big_test.go"],
        modified_paths=["cli/defenseclaw/huge.py"],
        base_line_counts={"cli/defenseclaw/huge.py": 2100},
    )
    assert len(errors) == 1
    assert "internal/foo/big.go" in errors[0]
    assert len(warnings) == 1
    assert "cli/defenseclaw/huge.py" in warnings[0]


def test_bloat_guardrails_pass_on_repository_tree() -> None:
    mod = _load_module()
    assert mod.main(["--root", str(ROOT)]) == 0


def test_ci_enforces_pr_bloat_guardrails_and_preserves_race_and_nightly_schedules() -> None:
    import yaml

    ci_doc = yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8"))
    ci_on = ci_doc.get(True, ci_doc.get("on", {}))
    assert "schedule" in ci_on

    version_sync = ci_doc["jobs"]["version-sync"]
    checkout = version_sync["steps"][0]
    assert "pull_request" in str(checkout["with"].get("fetch-depth", ""))
    guardrail_steps = [s for s in version_sync["steps"] if s.get("name") == "Check bloat guardrails"]
    assert len(guardrail_steps) == 1
    assert "--base-ref HEAD^1" in guardrail_steps[0]["run"]

    gw_race = ci_doc["jobs"]["go-test-gateway"]
    gw_run = "\n".join(str(s.get("run", "")) for s in gw_race["steps"])
    assert "--concurrency-tier concurrent" in gw_run
    assert "go test -json -race" in gw_run

    nightly_race = ci_doc["jobs"]["go-test-gateway-stateless-nightly-race"]
    assert "github.event_name != 'pull_request'" in str(nightly_race.get("if", ""))

    win_doc = yaml.safe_load((ROOT / ".github/workflows/windows-native.yml").read_text(encoding="utf-8"))
    win_on = win_doc.get(True, win_doc.get("on", {}))
    assert "schedule" in win_on
    win_tel = win_doc["jobs"]["windows-telemetry-registry"]
    assert "github.event_name != 'pull_request'" in str(win_tel.get("if", ""))
