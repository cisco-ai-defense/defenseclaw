# Copyright 2026 Cisco Systems, Inc. and its affiliates
# SPDX-License-Identifier: Apache-2.0

"""The CI upgrade lanes install cosign from a binary pinned by SHA-256.

sigstore/cosign-installer also fetches the binary's detached signature with
one unretried curl; on hosted runners in eastus and eastus2 that fetch failed
(exit 22) for the deb and rpm upgrade lanes while it served 200 elsewhere.
The lanes use the repository's install-cosign actions instead, which fetch
only the binary, with retries, and check its pinned digest.
"""

from __future__ import annotations

import re
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
CI = ROOT / ".github/workflows/ci.yml"
UNIX = ROOT / ".github/actions/install-cosign-unix/action.yml"
WINDOWS = ROOT / ".github/actions/install-cosign-windows/action.yml"
SHA256 = re.compile(r"^[0-9a-f]{64}$")


def _jobs() -> dict:
    return yaml.safe_load(CI.read_text(encoding="utf-8"))["jobs"]


def _uses(job: dict) -> list[str]:
    return [step.get("uses", "") for step in job.get("steps", [])]


def _upgrade_lanes() -> dict[str, dict]:
    return {
        key: job
        for key, job in _jobs().items()
        if str(job.get("name", "")).startswith("Enterprise Upgrade Lane") and any("cosign" in use for use in _uses(job))
    }


def test_ci_never_uses_sigstore_cosign_installer() -> None:
    offenders = [key for key, job in _jobs().items() if any("sigstore/cosign-installer" in u for u in _uses(job))]
    assert offenders == [], f"jobs still fetch cosign through sigstore/cosign-installer: {offenders}"


def test_unix_upgrade_lanes_install_cosign_by_pinned_digest() -> None:
    lanes = _upgrade_lanes()
    unix = {key: job for key, job in lanes.items() if "windows" not in str(job.get("runs-on", "")).lower()}
    assert len(unix) >= 2, f"expected the deb/rpm and pkg upgrade lanes, found {sorted(unix)}"
    for key, job in unix.items():
        uses = _uses(job)
        assert "./.github/actions/install-cosign-unix" in uses, f"{key} does not use install-cosign-unix: {uses}"
        fetch = next(i for i, step in enumerate(job["steps"]) if step.get("id") == "previous")
        assert uses.index("./.github/actions/install-cosign-unix") < fetch, f"{key} installs cosign after it needs it"


def test_install_cosign_unix_fetches_only_the_pinned_binary_with_retries() -> None:
    action = yaml.safe_load(UNIX.read_text(encoding="utf-8"))
    (step,) = action["runs"]["steps"]
    env, script = step["env"], step["run"]
    assert env["COSIGN_VERSION"] == "v2.6.3"
    for key in ("COSIGN_LINUX_AMD64_SHA256", "COSIGN_DARWIN_ARM64_SHA256"):
        assert SHA256.match(env[key]), f"{key} is not a SHA-256 digest"
    downloads = re.findall(r"releases/download/\$COSIGN_VERSION/(\S+)\"", script)
    assert downloads == ["$asset"], f"the action must download only the binary, got {downloads}"
    assert ".sig" not in script and ".pub" not in script, "the action must not fetch a signature or key"
    assert "--retry 5" in script and "--retry-all-errors" in script
    assert '[ "$got" != "$want" ]' in script and "exit 1" in script, "a digest mismatch must fail the step"
    assert 'echo "$dir" >> "$GITHUB_PATH"' in script


def test_cosign_actions_pin_the_same_release() -> None:
    unix = yaml.safe_load(UNIX.read_text(encoding="utf-8"))["runs"]["steps"][0]["env"]
    windows = yaml.safe_load(WINDOWS.read_text(encoding="utf-8"))["runs"]["steps"][0]["env"]
    assert unix["COSIGN_VERSION"] == windows["COSIGN_VERSION"]
