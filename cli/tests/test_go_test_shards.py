# Copyright 2026 Cisco Systems, Inc. and its affiliates
# SPDX-License-Identifier: Apache-2.0

import json
import os
import re
import sys
from pathlib import Path

import pytest
import yaml
from filelock import FileLock

import scripts.go_test_shards as go_test_shards
from scripts.go_test_shards import (
    MAX_RUN_PATTERN_CHARS,
    bounded_regexes,
    built_test_files,
    check_exact_cover,
    discover_test_files,
    match_test_files,
    package_test_seconds,
    partition_packages,
    partition_test_files,
    regex_names,
    run_shards,
    shard_regex,
    shard_timeout_seconds,
)
from scripts.go_test_shards import test_weigher as weigher_of


def test_go_test_file_shards_are_deterministic_and_exhaustive(tmp_path: Path) -> None:
    (tmp_path / "small_test.go").write_text(
        "package sample\nfunc TestSmall(t *testing.T) {}\nfunc FuzzInput(f *testing.F) {}\nfunc ExampleSmall() {}\n",
        encoding="utf-8",
    )
    (tmp_path / "large_test.go").write_text(
        "package sample\nfunc TestLargeA(t *testing.T) {}\nfunc TestLargeB(t *testing.T) {}\n" + ("// weight\n" * 50),
        encoding="utf-8",
    )

    files = discover_test_files(tmp_path)
    first = partition_test_files(files, 2)
    second = partition_test_files(files, 2)

    assert first == second
    assert sorted(name for shard in first for name in shard) == [
        "ExampleSmall",
        "FuzzInput",
        "TestLargeA",
        "TestLargeB",
        "TestSmall",
    ]
    assert set(first[0]).isdisjoint(first[1])
    assert {"TestLargeA", "TestLargeB"} in (set(first[0]), set(first[1]))


def test_go_shard_discovery_excludes_package_setup_and_non_tests(tmp_path: Path) -> None:
    (tmp_path / "sample_test.go").write_text(
        "package sample\n"
        "func TestMain(m *testing.M) {}\n"
        "func Testhelper(t *testing.T) {}\n"
        "func TestReal(t *testing.T) {}\n",
        encoding="utf-8",
    )
    assert discover_test_files(tmp_path) == [(tmp_path / "sample_test.go", ("TestReal",))]


def test_go_race_shard_uses_race_build_files() -> None:
    root = Path(__file__).resolve().parents[2]
    package = root / "internal/gateway"
    files = [
        (package / "gap0515_race_on_test.go", ("TestMarkerOn",)),
        (package / "gap0515_race_off_test.go", ("TestMarkerOff",)),
    ]
    built = {path.name for path, _ in built_test_files(files, package, race=True)}
    assert "gap0515_race_on_test.go" in built
    assert "gap0515_race_off_test.go" not in built


def _uses_go_from_go_mod(steps: list[dict], shared_setup_go: dict) -> bool:
    for step in steps:
        uses = str(step.get("uses", ""))
        params = step.get("with") or {}
        if uses.startswith("actions/setup-go@") and params.get("go-version-file") == "go.mod":
            return True
        if uses == "./.github/actions/setup-go":
            default_file = ((shared_setup_go.get("inputs") or {}).get("go-version-file") or {}).get("default")
            if params.get("go-version-file", default_file) == "go.mod":
                return True
    return False


def test_hosted_gateway_plans_use_the_built_file_set() -> None:
    root = Path(__file__).resolve().parents[2]
    shared_setup_go = yaml.safe_load((root / ".github/actions/setup-go/action.yml").read_text(encoding="utf-8"))
    assert any(
        str(step.get("uses", "")).startswith("actions/setup-go@")
        and (step.get("with") or {}).get("go-version-file") == "${{ inputs.go-version-file }}"
        for step in (shared_setup_go.get("runs") or {}).get("steps") or []
    ), "./.github/actions/setup-go must forward go-version-file to actions/setup-go"
    workflow = yaml.safe_load((root / ".github/workflows/ci.yml").read_text(encoding="utf-8"))
    python_steps = workflow["jobs"]["python-test"]["steps"]
    assert _uses_go_from_go_mod(python_steps, shared_setup_go), (
        "Python shard planner tests need the Go toolchain from go.mod"
    )
    windows_workflow = yaml.safe_load((root / ".github/workflows/windows-native.yml").read_text(encoding="utf-8"))
    windows_python_steps = windows_workflow["jobs"]["windows-python"]["steps"]
    assert _uses_go_from_go_mod(windows_python_steps, shared_setup_go), (
        "Windows Python shard planner tests need the Go toolchain from go.mod"
    )
    for job_name, expected in (
        ("go-test-gateway", "--built-files --race-build"),
        ("go-test-gateway-coverage", "--built-files"),
    ):
        steps = workflow["jobs"][job_name]["steps"]
        run = next(step["run"] for step in steps if "plan=(python3 scripts/go_test_shards.py" in step.get("run", ""))
        assert expected in run
        if job_name == "go-test-gateway-coverage":
            assert "--race-build" not in run


def test_go_test_shards_reject_invalid_count() -> None:
    with pytest.raises(ValueError, match="positive"):
        partition_test_files([], 0)
    with pytest.raises(ValueError, match="cannot exceed"):
        partition_test_files([], 1)


def test_run_shards_runs_every_shard_with_its_regex_and_fails_on_any(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    # Local race targets run the gateway package as parallel shards because one
    # race-enabled binary outlives the 60m timeout; every shard must run with
    # its own -run regex, and one failing shard must fail the target.
    probe = (
        'import sys; args = sys.argv[1:]; print("shard", args[0], args[args.index("-run") + 1]);'
        ' sys.exit(3 if args[0] == "1" else 0)'
    )
    command = [sys.executable, "-c", probe, "{shard}"]

    assert run_shards([["TestA"], ["TestB", "TestC"]], command) == 1
    out = capsys.readouterr().out
    assert "shard 0 ^(?:TestA)$" in out
    assert "shard 1 ^(?:TestB|TestC)$" in out
    assert "--- shard 2/2 exit 3" in out
    assert run_shards([["TestA"]], command) == 0


def _write_package(root: Path) -> Path:
    package = root / "pkg"
    package.mkdir()
    (package / "heavy_test.go").write_text(
        "package pkg\nfunc TestHeavyA(t *testing.T) {}\nfunc TestHeavyB(t *testing.T) {}\n", encoding="utf-8"
    )
    (package / "light_test.go").write_text(
        "package pkg\nfunc TestLightA(t *testing.T) {}\nfunc TestLightB(t *testing.T) {}\n", encoding="utf-8"
    )
    (package / "new_test.go").write_text("package pkg\nfunc TestUnrecorded(t *testing.T) {}\n", encoding="utf-8")
    return package


def test_timed_shards_split_a_heavy_file_and_still_run_unrecorded_tests(tmp_path: Path) -> None:
    files = discover_test_files(_write_package(tmp_path))
    seconds = {"TestHeavyA": 100.0, "TestHeavyB": 100.0, "TestLightA": 1.0, "TestLightB": 1.0, "*": 0.5}

    shards = partition_test_files(files, 2, seconds)

    assert partition_test_files(files, 2, seconds) == shards
    names = [name for shard in shards for name in shard]
    assert sorted(names) == ["TestHeavyA", "TestHeavyB", "TestLightA", "TestLightB", "TestUnrecorded"]
    # The heavy file outweighs half a shard, so its two tests land apart.
    assert {"TestHeavyA", "TestHeavyB"} not in (set(shards[0]), set(shards[1]))
    assert check_exact_cover(shards, sorted(names)) == []


def test_split_tests_bounds_the_selector_even_when_a_file_has_many_fast_tests(tmp_path: Path) -> None:
    (tmp_path / "many_test.go").write_text(
        "package sample\n" + "".join(f"func TestFast{i}(t *testing.T) {{}}\n" for i in range(5)),
        encoding="utf-8",
    )
    for file_name, stem in (("heavy", "Heavy"), ("other", "Other")):
        (tmp_path / f"{file_name}_test.go").write_text(
            "package sample\n" + "".join(f"func Test{stem}{i}(t *testing.T) {{}}\n" for i in range(5)),
            encoding="utf-8",
        )
    files = discover_test_files(tmp_path)
    seconds = {"*": 1.0, **{f"Test{stem}{i}": 5.0 for stem in ("Heavy", "Other") for i in range(5)}}

    grouped = partition_test_files(files, 3, seconds)
    shards = partition_test_files(files, 3, seconds, split_tests=True)
    assert max(map(len, shards)) < max(map(len, grouped))
    assert sum(any(name.startswith("TestFast") for name in shard) for shard in shards) >= 2
    assert check_exact_cover(shards, [name for _, names in files for name in names]) == []
    one_file = [item for item in files if item[0].name == "many_test.go"]
    assert sorted(name for shard in partition_test_files(one_file, 2, seconds, split_tests=True) for name in shard) == [
        f"TestFast{i}" for i in range(5)
    ]
    with pytest.raises(ValueError, match="requires per-test timings"):
        partition_test_files(files, 3, split_tests=True)


def test_exact_cover_reports_missing_duplicate_and_unknown_items() -> None:
    problems = check_exact_cover([["A", "B"], ["B", "X"]], ["A", "B", "C"])

    assert "B is in 2 shards" in problems
    assert "C is in no shard" in problems
    assert "X was not discovered" in problems


def test_package_mode_splits_a_slow_package_and_covers_every_package_once(tmp_path: Path) -> None:
    (tmp_path / "go.mod").write_text("module example.com/m\n", encoding="utf-8")
    _write_package(tmp_path)
    packages = ["example.com/m/pkg"] + [f"example.com/m/p{index}" for index in range(5)]
    timings = {
        "packages": {"example.com/m/pkg": 200.0, **{f"example.com/m/p{index}": 10.0 for index in range(4)}},
        "tests": {"pkg": {"TestHeavyA": 100.0, "TestHeavyB": 100.0, "*": 0.5}},
    }

    shards = partition_packages(packages, 3, timings, root=tmp_path)

    whole = sorted(package for shard in shards for package, regex in shard if not regex)
    parts = [regex_names(regex) for shard in shards for package, regex in shard if regex]
    # p4 has no recorded time and still runs.
    assert whole == [f"example.com/m/p{index}" for index in range(5)]
    assert len(parts) >= 2
    assert sorted(name for part in parts for name in part) == [
        "TestHeavyA",
        "TestHeavyB",
        "TestLightA",
        "TestLightB",
        "TestUnrecorded",
    ]


def test_package_mode_splits_a_slow_package_without_test_times_by_file_size(tmp_path: Path) -> None:
    (tmp_path / "go.mod").write_text("module example.com/m\n", encoding="utf-8")
    _write_package(tmp_path)
    packages = ["example.com/m/pkg"] + [f"example.com/m/p{index}" for index in range(4)]
    # A package with no recorded test times that outweighs 60% of a shard
    # (internal/cli on Windows, GAP-1066) runs in parts by test-file size.
    heavy = {"packages": {"example.com/m/pkg": 200.0, **{f"example.com/m/p{index}": 10.0 for index in range(4)}}}

    shards = partition_packages(packages, 3, heavy, root=tmp_path)

    whole = sorted(package for shard in shards for package, regex in shard if not regex)
    parts = [regex_names(regex) for shard in shards for package, regex in shard if regex]
    assert whole == [f"example.com/m/p{index}" for index in range(4)]
    assert len(parts) >= 2
    tests = sorted(name for _, names in discover_test_files(tmp_path / "pkg") for name in names)
    assert check_exact_cover(parts, tests) == []
    # The benign twin: inside 60% of a shard the package still runs whole.
    light = {"packages": {"example.com/m/pkg": 5.0, **{f"example.com/m/p{index}": 10.0 for index in range(4)}}}
    assert all(not regex for shard in partition_packages(packages, 3, light, root=tmp_path) for _, regex in shard)


def test_package_parts_run_in_patterns_that_fit_one_command_line(tmp_path: Path, monkeypatch) -> None:
    (tmp_path / "go.mod").write_text("module example.com/m\n", encoding="utf-8")
    _write_package(tmp_path)
    packages = ["example.com/m/pkg"] + [f"example.com/m/p{index}" for index in range(4)]
    heavy = {"packages": {"example.com/m/pkg": 200.0, **{f"example.com/m/p{index}": 10.0 for index in range(4)}}}
    tests = sorted(name for _, names in discover_test_files(tmp_path / "pkg") for name in names)
    whole_plan = partition_packages(packages, 3, heavy, root=tmp_path)
    # A part longer than the bound runs as several patterns, each inside it,
    # on the shard of its part, and every test still runs exactly once.
    monkeypatch.setattr(go_test_shards, "MAX_RUN_PATTERN_CHARS", max(len(shard_regex([name])) for name in tests))
    shards = partition_packages(packages, 3, heavy, root=tmp_path)
    patterns = [regex for shard in shards for _, regex in shard if regex]
    assert len(patterns) > sum(1 for shard in whole_plan for _, regex in shard if regex)
    assert all(len(regex) <= go_test_shards.MAX_RUN_PATTERN_CHARS for regex in patterns), patterns
    assert check_exact_cover([regex_names(regex) for regex in patterns], tests) == []
    for planned, bounded in zip(whole_plan, shards):
        assert {name for _, regex in planned for name in regex_names(regex)} == {
            name for _, regex in bounded for name in regex_names(regex)
        }
    # The benign twin: parts inside the real bound stay one pattern each.
    monkeypatch.undo()
    assert bounded_regexes(tests) == [shard_regex(tests)]
    assert partition_packages(packages, 3, heavy, root=tmp_path) == whole_plan


def test_windows_remaining_package_parts_fit_one_command_line() -> None:
    root = Path(__file__).resolve().parents[2]
    timings = json.loads((root / "scripts/test-timings/go-windows.json").read_text(encoding="utf-8"))
    prefix = "github.com/defenseclaw/defenseclaw/"
    excluded = {
        prefix + path
        for path in ("internal/gateway", "internal/gateway/connector", "internal/gateway/connector/hookexec")
    }
    packages = sorted(set(timings["packages"]) - excluded)
    workflow = (root / ".github/workflows/windows-native.yml").read_text(encoding="utf-8")
    shard_count = int(re.search(r"\$remainingPackageShardCount = (\d+)", workflow).group(1))
    shards = partition_packages(packages, shard_count, timings, root=root)
    # Windows Native CI run 42974860632 (rel/1.0.9 a2ac2452a2): pk5, pk6 and
    # pk7 could not start their internal/cli part, a -run regex of about
    # 57,000 characters, past the 32,767 a Windows command line holds. Each
    # pattern keeps under half of that, which leaves room for go.exe, its
    # other flags and the test binary it starts.
    patterns = {package: [] for shard in shards for package, regex in shard if regex}
    for shard in shards:
        for package, regex in shard:
            if regex:
                assert len(regex) <= 32_767 // 2, (package, len(regex))
                patterns[package].append(regex_names(regex))
    assert prefix + "internal/cli" in patterns
    for package, parts in patterns.items():
        tests = sorted(name for _, names in discover_test_files(root / package.removeprefix(prefix)) for name in names)
        assert check_exact_cover(parts, tests) == [], package


def test_linux_connector_parts_separate_the_ci_timeout_cluster() -> None:
    root = Path(__file__).resolve().parents[2]
    timings = json.loads((root / "scripts/test-timings/go-linux.json").read_text(encoding="utf-8"))
    connector = "github.com/defenseclaw/defenseclaw/internal/gateway/connector"
    packages = sorted(
        set(timings["packages"])
        - {"github.com/defenseclaw/defenseclaw/internal/audit", "github.com/defenseclaw/defenseclaw/internal/gateway"}
    )
    shards = partition_packages(packages, 12, timings, root=root)
    parts = [regex_names(regex) for shard in shards for package, regex in shard if package == connector]
    assert parts

    # CI run 41444114280 timed out when these measured tests shared one
    # connector part. Their elapsed time alone exceeded most of its 11 minutes.
    observed_seconds = {
        "TestConnectorScopedHookReadFailureClearsGenericEnv": 149.5,
        "TestShellHookFailureRecordsNameTheOutcomeTheHookApplied": 103.3,
        "TestShellHookBlockSurvivesHostileEnvironments": 100.1,
        "TestShellHookLoweredBodyCapOnlyTightens": 73.8,
        "TestPerUserShellHookOutageOpenOnlyForAnOutage": 63.8,
        "TestPerUserShellHookOutageFollowsTheConfigNow": 44.2,
    }
    assert all(sum(observed_seconds.get(name, 0) for name in part) < 300 for part in parts)


def test_linux_remaining_package_shards_plan_inside_the_shared_deadline() -> None:
    root = Path(__file__).resolve().parents[2]
    workflow = yaml.safe_load((root / ".github/workflows/ci.yml").read_text(encoding="utf-8"))
    shard_count = len(workflow["jobs"]["go-test-other"]["strategy"]["matrix"]["shard"])
    timings = json.loads((root / "scripts/test-timings/go-linux.json").read_text(encoding="utf-8"))
    prefix = "github.com/defenseclaw/defenseclaw/"
    packages = sorted(set(timings["packages"]) - {prefix + "internal/audit", prefix + "internal/gateway"})
    shards = partition_packages(packages, shard_count, timings, root=root)

    def planned(package: str, regex: str) -> float:
        if not regex:
            return float(timings["packages"][package])
        seconds = timings["tests"][package.removeprefix(prefix)]
        return sum(float(seconds.get(name, seconds["*"])) for name in regex_names(regex))

    # Run 42452817096: shard 9 held internal/cli (315 s) and a connector part
    # that its recorded times put at 308 s but that took 422 s and more, so the
    # part was stopped by the 16-minute shard deadline. The recorded times are
    # now the package wall times of that run. A shard step also spends time
    # building its race test binaries, which the recorded times leave out (402
    # s of package time took 540 s), so a shard plans at most 600 of the 960
    # seconds of the shared deadline.
    # Run 43080425819 (rel/1.0.9 b3638ee613): shard 5, planned at 574 s,
    # held six internal/cli runs and a hookexec part that took about 760 s of tests
    # and 300 s of builds, so hookexec met the deadline at 3m44s. Its slowest
    # new tests weighed as fast tests. The recorded times are now the larger
    # of the times of three rel/1.0.9 runs, in 19 shards.
    loads = [sum(planned(package, regex) for package, regex in shard) for shard in shards]
    assert max(loads) <= 600, loads


def test_linux_remaining_package_times_count_the_tests_of_the_shard_that_met_the_deadline() -> None:
    root = Path(__file__).resolve().parents[2]
    timings = json.loads((root / "scripts/test-timings/go-linux.json").read_text(encoding="utf-8"))["tests"]
    # Seconds measured on 1.0.13 (runs 49029312820 + 49025600210; originally
    # missed in shard 5 of run 43080425819, where each weighed the fast-test
    # mean "*", under 0.2 s, before 1.0.13 startup/hook speedups cut ~5 s off
    # the slowest internal/cli and hookexec cases).
    observed_seconds = {
        ("internal/cli", "TestWorkerRestoresTheScriptAndTheEntryDamagedInOneChange"): 35.2,
        ("internal/cli", "TestWorkerRechecksARepairedTargetAndKeepsBothRestores"): 17.3,
        ("internal/cli", "TestWorkerNamesNoChangeForAnElementFileTooLargeToRead"): 12.9,
        ("internal/cli", "TestEnterpriseHookWorkerTimedOutInsideInstallKeepsTheRestore"): 6.7,
        ("internal/gateway/connector/hookexec", "TestSlowOwnerReadOfTheOwnFrozenGatewayStaysAnOutage"): 9.6,
    }
    # A later refresh measures them again (to the 0.1 s the file rounds to,
    # and a run a little faster); what must not happen is the fast-test mean.
    for (package, name), seconds in observed_seconds.items():
        recorded = timings[package]
        assert name in recorded, (package, name)
        assert float(recorded[name]) >= seconds - 0.15, (package, name)


def test_connector_matrix_parts_balance_on_the_times_of_the_matrix_run() -> None:
    # The Connector Matrix job runs the connector package without -race, 4 parts
    # in a 20-minute job. Balanced on the -race times of go-linux.json, part 0
    # held most of the shell-hook tests and ran past the job limit while the other
    # parts ran 4 to 8 minutes (GAP-0834). The matrix has its own times, from a run of
    # the matrix tests in a 4-CPU Ubuntu 26.04 container.
    root = Path(__file__).resolve().parents[2]
    timings = json.loads((root / "scripts/test-timings/go-linux-connector-matrix.json").read_text(encoding="utf-8"))
    seconds = timings["tests"]["internal/gateway/connector"]
    pattern = "Connector|Hook|CodeGuard|Telemetry|OTLP|AgentHook|Mode|Setup|Teardown|Capability|Matrix"
    files = match_test_files(discover_test_files(root / "internal/gateway/connector"), pattern)
    parts = partition_test_files(files, 4, seconds)

    expected = sorted({name for _, names in files for name in names})
    assert check_exact_cover(parts, expected) == []
    default = seconds["*"]
    weights = [sum(seconds.get(name, default) for name in part) for part in parts]
    # The recorded run of the whole package is 1,413 s: each part is a quarter of
    # it (353 s) plus whatever the one test of 330 s forces; none may be near the
    # 840 s a part can use of the 14-minute go test limit.
    assert max(weights) < 1.25 * (sum(weights) / len(weights))
    assert max(weights) < 480


def _gateway_shard_count(root: Path) -> int:
    """The GO_TEST_SHARDS of the Go Gateway Test job, checked against its matrix."""
    job = yaml.safe_load((root / ".github/workflows/ci.yml").read_text(encoding="utf-8"))["jobs"]["go-test-gateway"]
    shards = int(
        next(step["env"]["GO_TEST_SHARDS"] for step in job["steps"] if "GO_TEST_SHARDS" in step.get("env", {}))
    )
    assert job["strategy"]["matrix"]["shard"] == list(range(shards))
    return shards


def _gateway_job_shard_count(root: Path, job_name: str) -> int:
    job = yaml.safe_load((root / ".github/workflows/ci.yml").read_text(encoding="utf-8"))["jobs"][job_name]
    shards = int(
        next(step["env"]["GO_TEST_SHARDS"] for step in job["steps"] if "GO_TEST_SHARDS" in step.get("env", {}))
    )
    assert job["strategy"]["matrix"]["shard"] == list(range(shards))
    return shards


def _shared_gateway_built_files(
    tmp_path_factory: pytest.TempPathFactory,
    package: Path,
    *,
    race: bool,
) -> list[tuple[Path, tuple[str, ...]]]:
    """Share one `go list` per (race, GOOS, GOARCH) across xdist workers in this run."""
    discovered = discover_test_files(package)
    base = tmp_path_factory.getbasetemp()
    if os.environ.get("PYTEST_XDIST_WORKER"):
        base = base.parent
    cache_dir = base / "shared-go-test-shards-built-files"
    cache_dir.mkdir(parents=True, exist_ok=True)
    goos = os.environ.get("GOOS", "") or "host"
    goarch = os.environ.get("GOARCH", "") or "host"
    key = f"gateway-race-{int(race)}-{goos}-{goarch}"
    cache_file = cache_dir / f"{key}.json"
    with FileLock(str(cache_dir / f".{key}.lock")):
        if cache_file.is_file():
            built_names = set(json.loads(cache_file.read_text(encoding="utf-8")))
        else:
            built_names = {path.name for path, _ in built_test_files(discovered, package, race=race)}
            tmp = cache_dir / f"{key}.{os.getpid()}.tmp"
            tmp.write_text(json.dumps(sorted(built_names)), encoding="utf-8")
            tmp.replace(cache_file)
    return [(path, names) for path, names in discovered if path.name in built_names]


def test_linux_gateway_shards_keep_ordinary_tests_covered(tmp_path_factory: pytest.TempPathFactory) -> None:
    root = Path(__file__).resolve().parents[2]
    race_seconds = json.loads((root / "scripts/test-timings/go-linux.json").read_text(encoding="utf-8"))["tests"][
        "internal/gateway"
    ]
    plain_seconds = package_test_seconds(
        [
            json.loads((root / "scripts/test-timings/go-linux-plain.json").read_text(encoding="utf-8")),
            json.loads((root / "scripts/test-timings/go-linux.json").read_text(encoding="utf-8")),
        ],
        "internal/gateway",
    )
    package = root / "internal/gateway"
    all_race = _shared_gateway_built_files(tmp_path_factory, package, race=True)
    conc_files = go_test_shards.filter_concurrency_tier(all_race, "concurrent")
    stateless_files = go_test_shards.filter_concurrency_tier(all_race, "stateless")
    conc_shards = partition_test_files(conc_files, _gateway_shard_count(root), race_seconds)
    stateless_shards = partition_test_files(
        stateless_files, _gateway_job_shard_count(root, "go-test-gateway-stateless"), plain_seconds
    )
    all_names = [name for _, file_names in all_race for name in file_names]
    # Concurrent (-race) union stateless (plain) must cover 100% of built tests with zero overlap.
    assert check_exact_cover(conc_shards + stateless_shards, all_names) == []
    assert sum("TestAgentHookDispatch_BlockFiresOnBlock" in shard for shard in conc_shards) == 1


def test_linux_gateway_shard_timeouts_fit_the_job(tmp_path_factory: pytest.TempPathFactory) -> None:
    root = Path(__file__).resolve().parents[2]
    seconds = json.loads((root / "scripts/test-timings/go-linux.json").read_text(encoding="utf-8"))["tests"][
        "internal/gateway"
    ]
    plain_seconds = package_test_seconds(
        [
            json.loads((root / "scripts/test-timings/go-linux-plain.json").read_text(encoding="utf-8")),
            json.loads((root / "scripts/test-timings/go-linux.json").read_text(encoding="utf-8")),
        ],
        "internal/gateway",
    )
    for name in (
        "TestGAP0013ProtectedTargetBlocksOnlyWhenKnownClaudeCode",
        "TestGAP0013ProtectedTargetBlocksOnlyWhenKnownCodex",
        "TestRouteOnlyHumanTextMatchesTheFullDecodeRandom",
    ):
        assert seconds[name] > 30, name
    package = root / "internal/gateway"
    all_race = _shared_gateway_built_files(tmp_path_factory, package, race=True)
    all_plain = _shared_gateway_built_files(tmp_path_factory, package, race=False)
    checks = [
        ("go-test-gateway", go_test_shards.filter_concurrency_tier(all_race, "concurrent"), seconds),
        ("go-test-gateway-stateless", go_test_shards.filter_concurrency_tier(all_plain, "stateless"), plain_seconds),
        (
            "go-test-gateway-stateless-nightly-race",
            go_test_shards.filter_concurrency_tier(all_race, "stateless"),
            seconds,
        ),
    ]
    for job_name, tier_files, tier_seconds in checks:
        weigh = go_test_shards.test_weigher(tier_seconds)
        count = _gateway_job_shard_count(root, job_name)
        for index, shard in enumerate(partition_test_files(tier_files, count, tier_seconds)):
            planned = sum(weigh(name) for name in shard)
            wanted = planned * go_test_shards.TIMEOUT_HEADROOM + go_test_shards.TIMEOUT_PAD_SECONDS
            assert wanted < go_test_shards.TIMEOUT_CAP_SECONDS, (job_name, index, planned)
            assert shard_timeout_seconds(shard, tier_seconds) >= planned * go_test_shards.TIMEOUT_HEADROOM


def _gateway_coverage_shard_count(root: Path) -> int:
    job = yaml.safe_load((root / ".github/workflows/ci.yml").read_text(encoding="utf-8"))["jobs"][
        "go-test-gateway-coverage"
    ]
    shards = int(
        next(step["env"]["GO_TEST_SHARDS"] for step in job["steps"] if "GO_TEST_SHARDS" in step.get("env", {}))
    )
    assert job["strategy"]["matrix"]["shard"] == list(range(shards))
    return shards


def test_linux_gateway_coverage_shards_cover_every_test_inside_the_job(
    tmp_path_factory: pytest.TempPathFactory,
) -> None:
    # The coverage shards plan on the plain -covermode=atomic times
    # (go-linux-cover.json): every gateway test in exactly one shard, and no
    # shard at the cap.
    root = Path(__file__).resolve().parents[2]
    seconds = json.loads((root / "scripts/test-timings/go-linux-cover.json").read_text(encoding="utf-8"))["tests"][
        "internal/gateway"
    ]
    package = root / "internal/gateway"
    files = _shared_gateway_built_files(tmp_path_factory, package, race=False)
    shards = partition_test_files(files, _gateway_coverage_shard_count(root), seconds)
    names = [name for _, file_names in files for name in file_names]
    assert check_exact_cover(shards, names) == []
    weigh = go_test_shards.test_weigher(seconds)
    for index, shard in enumerate(shards):
        planned = sum(weigh(name) for name in shard)
        wanted = planned * go_test_shards.TIMEOUT_HEADROOM + go_test_shards.TIMEOUT_PAD_SECONDS
        assert wanted < go_test_shards.TIMEOUT_CAP_SECONDS, (index, planned)


def test_linux_audit_shard_timeouts_fit_the_job() -> None:
    # The audit matrix must keep each measured shard below the timeout cap
    # after headroom and the fixed pad, even when new test weights arrive.
    root = Path(__file__).resolve().parents[2]
    seconds = json.loads((root / "scripts/test-timings/go-linux.json").read_text(encoding="utf-8"))["tests"][
        "internal/audit"
    ]
    workflow = yaml.safe_load((root / ".github/workflows/ci.yml").read_text(encoding="utf-8"))
    job = workflow["jobs"]["go-test-audit"]
    shards = int(
        next(step["env"]["GO_TEST_SHARDS"] for step in job["steps"] if "GO_TEST_SHARDS" in step.get("env", {}))
    )
    # Every shard index the matrix runs is one the plan has, and back.
    assert job["strategy"]["matrix"]["shard"] == list(range(shards))
    files = discover_test_files(root / "internal/audit")
    weigh = go_test_shards.test_weigher(seconds)
    for index, shard in enumerate(partition_test_files(files, shards, seconds)):
        planned = sum(weigh(name) for name in shard)
        wanted = planned * go_test_shards.TIMEOUT_HEADROOM + go_test_shards.TIMEOUT_PAD_SECONDS
        assert wanted < go_test_shards.TIMEOUT_CAP_SECONDS, (index, planned)


def test_shard_timeout_is_the_planned_time_with_headroom_inside_floor_and_cap(
    tmp_path: Path, monkeypatch, capsys
) -> None:
    seconds = {"TestA": 300.0, "TestB": 100.0, "TestC": 10.0, "*": 0.5}
    assert shard_timeout_seconds(["TestA", "TestB"], seconds) == 660  # 400 x 1.5 + 60
    assert shard_timeout_seconds(["TestC", "TestUnrecorded"], seconds) == 600  # floor
    assert shard_timeout_seconds(["TestA", "TestB", "TestA2"], {**seconds, "TestA2": 300.0}) == 720  # cap

    package = tmp_path / "pkg" / "a"
    package.mkdir(parents=True)
    (package / "a_test.go").write_text("package a\nfunc TestA(t *testing.T) {}\n", encoding="utf-8")
    (package / "b_test.go").write_text(
        "package a\nfunc TestB(t *testing.T) {}\nfunc TestC(t *testing.T) {}\n", encoding="utf-8"
    )
    timings = tmp_path / "go-linux.json"
    timings.write_text(json.dumps({"tests": {"pkg/a": seconds}}), encoding="utf-8")
    monkeypatch.setattr(go_test_shards, "ROOT", tmp_path)
    argv = ["go_test_shards.py", "--package-dir", str(package), "--shard-count", "2", "--timings", str(timings)]
    for index, want in ((0, "600s"), (1, "600s")):  # TestA alone (510 s) and TestB + TestC (225 s): both at the floor
        monkeypatch.setattr(sys, "argv", [*argv, "--shard-index", str(index), "--timeout"])
        assert go_test_shards.main() == 0
        assert capsys.readouterr().out.strip() == want

    # Without recorded times there is no plan to time.
    monkeypatch.setattr(sys, "argv", [*argv[:-2], "--shard-index", "0", "--timeout"])
    with pytest.raises(SystemExit) as exc:
        go_test_shards.main()
    assert exc.value.code == 2
    assert "--timeout needs --timings" in capsys.readouterr().err


OPERATOR_COLLECTOR_PARTS = tuple(
    f"TestClaudeMarkedOperatorCollectorKeepsBytes{goos}" for goos in ("Linux", "Darwin", "Windows")
)


def test_windows_connector_shards_count_the_operator_collector_matrix() -> None:
    # GAP-2199: the operator collector matrix runs 126 full Claude
    # Setup/Teardown subtests (231 s on a native Windows preflight host).
    # Unrecorded, it weighed the 0.18 s "*" default, so the balancer put it
    # beside a full 288 s shard and the connector package hit its 660 s Go
    # timeout on the hosted runner (a slow run, not a blocked write).
    import json
    import statistics

    root = Path(__file__).resolve().parents[2]
    timings = json.loads((root / "scripts/test-timings/go-windows.json").read_text(encoding="utf-8"))
    tests = timings["tests"]["internal/gateway/connector"]
    files = discover_test_files(root / "internal/gateway/connector")
    shards = partition_test_files(files, 16, tests)
    measured = dict(tests, **{name: 231.3 / len(OPERATOR_COLLECTOR_PARTS) for name in OPERATOR_COLLECTOR_PARTS})
    default = tests["*"]
    weights = [sum(float(measured.get(name, default)) for name in shard) for shard in shards]
    for part in OPERATOR_COLLECTOR_PARTS:
        holder = next(i for i, shard in enumerate(shards) if part in shard)
        assert weights[holder] <= 1.25 * statistics.median(weights), (part, holder, weights)


def test_windows_operator_collector_matrix_fits_one_shard_timeout() -> None:
    # GAP-2645: alone in its shard, the one 126-subtest test still ran past
    # the 660 s connector -timeout on a hosted runner about 1.9 times slower
    # than the recorded 427.7 s. Split per fixture GOOS, each part has a
    # recorded time and stays under half that timeout.
    import json

    root = Path(__file__).resolve().parents[2]
    tests = json.loads((root / "scripts/test-timings/go-windows.json").read_text(encoding="utf-8"))["tests"][
        "internal/gateway/connector"
    ]
    names = {name for _, file_names in discover_test_files(root / "internal/gateway/connector") for name in file_names}
    assert "TestClaudeMarkedOperatorCollectorKeepsBytes" not in names | set(tests)
    for part in OPERATOR_COLLECTOR_PARTS:
        assert part in names, part
        assert 0 < float(tests[part]) <= 330, (part, tests.get(part))


# Hosted Windows Native CI 46324012674 (rel d5fc0f30c1), gateway shards: the
# times of tests go-windows.json did not record (each weighed the 0.153 s
# "*"), and of the shard's longest test, cut off at the 840 s go.exe kill
# after at least 310 s (312 to 318 s on the native Windows hosts). The three
# TestRunGuardrail* tests stopped skipping on Windows in push 55
# (rel-1-0-10:GAP-1527).
GAP2330_HOSTED_SECONDS = {
    "TestRunGuardrailMultiAgentSettingsRefusalKeepsOtherConnectors": 72.0,
    "TestRunGuardrailMultiDisablingARefusedConnectorKeepsOtherConnectors": 42.5,
    "TestRunGuardrailRemovingARefusedConnectorStartsTheRemainingOne": 33.3,
    "TestGAP2321WrappedHostNamespaceEntryKeepsThePlainFinding": 38.9,
    "TestGAP2320WrappedHostNamespaceEntryKeepsThePlainFinding": 11.3,
    "TestRunGuardrailMultiRemovedAgentKeepsOtherConnectors": 7.9,
}


def test_windows_gateway_shards_count_the_tests_hosted_runs_timed() -> None:
    # rel-1-0-10:GAP-2330: unrecorded, the three tests (148 s on the hosted
    # runner) weighed 0.153 s each, and the balancer put all three in gw2
    # beside TestTrustedDispatchMemoSameAnswer: 389 s planned, about 600 s
    # run, and go.exe (about 260 s of it the test build) hit its 840 s kill.
    # Planned on the recorded times, no shard that holds one of them weighs
    # more than 1.25 times the median shard at the hosted times.
    import statistics

    root = Path(__file__).resolve().parents[2]
    workflow = (root / ".github/workflows/windows-native.yml").read_text(encoding="utf-8")
    shard_count = int(re.search(r"\$nativeTestShardCount = (\d+)", workflow).group(1))
    tests = json.loads((root / "scripts/test-timings/go-windows.json").read_text(encoding="utf-8"))["tests"][
        "internal/gateway"
    ]
    names = {name for _, file_names in discover_test_files(root / "internal/gateway") for name in file_names}
    assert set(GAP2330_HOSTED_SECONDS) <= names, sorted(set(GAP2330_HOSTED_SECONDS) - names)
    shards = partition_test_files(discover_test_files(root / "internal/gateway"), shard_count, tests)
    weigh = weigher_of(dict(tests, **GAP2330_HOSTED_SECONDS))
    weights = [sum(weigh(name) for name in shard) for shard in shards]
    for name in GAP2330_HOSTED_SECONDS:
        holder = next(i for i, shard in enumerate(shards) if name in shard)
        assert weights[holder] <= 1.25 * statistics.median(weights), (name, holder, round(weights[holder]))


def test_match_keeps_the_tests_a_run_pattern_selects_and_still_covers_them(tmp_path: Path) -> None:
    # The CI connector matrix shards only the connector tests its -run
    # pattern selects; every selected test is in exactly one part.
    (tmp_path / "a_test.go").write_text(
        "package sample\nfunc TestHookOne(t *testing.T) {}\nfunc TestPlain(t *testing.T) {}\n", encoding="utf-8"
    )
    (tmp_path / "b_test.go").write_text("package sample\nfunc TestOther(t *testing.T) {}\n", encoding="utf-8")
    (tmp_path / "c_test.go").write_text(
        "package sample\nfunc TestSetupTwo(t *testing.T) {}\nfunc TestModeThree(t *testing.T) {}\n", encoding="utf-8"
    )

    files = match_test_files(discover_test_files(tmp_path), "Hook|Setup|Mode")
    assert [names for _, names in files] == [("TestHookOne",), ("TestModeThree", "TestSetupTwo")]
    shards = partition_test_files(files, 2)
    assert check_exact_cover(shards, ["TestHookOne", "TestModeThree", "TestSetupTwo"]) == []
    with pytest.raises(ValueError):
        match_test_files(files, "Hook/sub")


def test_test_mode_weighs_the_first_timings_that_record_the_package(tmp_path: Path, monkeypatch, capsys) -> None:
    # The macOS gateway parts pass go-darwin.json, then go-linux.json: the
    # Linux times plan the parts until a refresh records the package's macOS
    # times, which then win. A file without the package is skipped.
    darwin_without = {"tests": {"pkg/other": {"TestA": 50.0}}}
    darwin_with = {"tests": {"pkg/a": {"TestA": 1.0, "TestB": 90.0, "*": 0.1}}}
    linux = {"tests": {"pkg/a": {"TestA": 80.0, "TestB": 1.0, "*": 0.1}}}
    assert package_test_seconds([darwin_without, linux], "pkg/a") == linux["tests"]["pkg/a"]
    assert package_test_seconds([darwin_with, linux], "pkg/a") == darwin_with["tests"]["pkg/a"]
    assert package_test_seconds([darwin_without], "pkg/a") is None

    package = tmp_path / "pkg" / "a"
    package.mkdir(parents=True)
    (package / "a_test.go").write_text(
        "package sample\nfunc TestA(t *testing.T) {}\nfunc TestB(t *testing.T) {}\n", encoding="utf-8"
    )
    (package / "b_test.go").write_text("package sample\nfunc TestC(t *testing.T) {}\n", encoding="utf-8")
    timings = tmp_path / "go-darwin.json"
    other = tmp_path / "go-linux.json"
    other.write_text(json.dumps(linux), encoding="utf-8")
    monkeypatch.setattr(go_test_shards, "ROOT", tmp_path)
    argv = ["go_test_shards.py", "--package-dir", str(package), "--shard-count", "2", "--shard-index", "0"]
    monkeypatch.setattr(sys, "argv", [*argv, "--timings", str(timings), "--timings", str(other)])
    for darwin, heaviest in ((darwin_without, "TestA"), (darwin_with, "TestB")):
        timings.write_text(json.dumps(darwin), encoding="utf-8")
        assert go_test_shards.main() == 0
        assert capsys.readouterr().out.strip() == shard_regex([heaviest])

    listing = tmp_path / "packages.txt"
    listing.write_text("example.com/a\nexample.com/b\n", encoding="utf-8")
    monkeypatch.setattr(
        sys,
        "argv",
        ["go_test_shards.py", "--packages-file", str(listing), "--shard-count", "1", "--shard-index", "0"]
        + ["--timings", str(timings), "--timings", str(other)],
    )
    with pytest.raises(SystemExit) as exc:
        go_test_shards.main()
    assert exc.value.code == 2
    assert "package mode takes one --timings" in capsys.readouterr().err


def test_windows_hookexec_matrix_covers_each_test_once_with_time_headroom() -> None:
    root = Path(__file__).resolve().parents[2]
    workflow = yaml.safe_load((root / ".github/workflows/windows-native.yml").read_text(encoding="utf-8"))
    job = workflow["jobs"]["windows-go"]
    entries = job["strategy"]["matrix"]["include"]
    hookexec_parts = [(part["shard"], part["index"]) for part in entries if part["kind"] == "hookexec"]
    assert hookexec_parts == [(f"hx{index}", index) for index in range(6)]

    uv_step = next(step for step in job["steps"] if step.get("uses", "").startswith("astral-sh/setup-uv@"))
    assert "matrix.kind == 'hookexec'" in uv_step["if"]
    run = next(
        step["run"] for step in job["steps"] if step.get("name") == "Full native Windows Go test, vet, and build"
    )
    hookexec = run.split("if ($suiteKind -eq 'hookexec') {", 1)[1].split("if ($suiteKind -eq 'packages') {", 1)[0]
    packages = run.split("if ($suiteKind -eq 'packages') {", 1)[1].split("if ($suiteKind -eq 'gateway'", 1)[0]
    assert "$hookexecTestShardCount = 6" in run
    assert "'--package-dir', 'internal/gateway/connector/hookexec'" in hookexec
    assert "'--split-tests'" in hookexec
    assert "'--timings', 'scripts/test-timings/go-windows.json'" in hookexec
    assert "'-run', $shardPattern" in hookexec
    assert "'-timeout=11m'" in hookexec
    assert "-GoTestFailureSummaryPath $goFailureSummary" in hookexec
    assert "'--exclude', 'github.com/defenseclaw/defenseclaw/internal/gateway/connector/hookexec'" in packages

    timings = json.loads((root / "scripts/test-timings/go-windows.json").read_text(encoding="utf-8"))
    seconds = timings["tests"]["internal/gateway/connector/hookexec"]
    files = discover_test_files(root / "internal/gateway/connector/hookexec")
    shards = partition_test_files(files, len(hookexec_parts), seconds, split_tests=True)
    discovered = sorted({name for _, names in files for name in names})
    assert check_exact_cover(shards, discovered) == []
    assert all(shards)
    assert max(map(len, shards)) <= 150
    assert sum("TestPerUserNativeHookOutageOpenOnlyForAnOutage" in shard for shard in shards) == 1
    assert sum("TestAgentHostHeaderIsSentOnlyByManagedHooks" in shard for shard in shards) == 1
    estimated = [sum(float(seconds.get(name, seconds["*"])) for name in shard) for shard in shards]
    assert max(estimated) < 0.6 * 14 * 60, estimated


def test_windows_remaining_package_control_stays_covered() -> None:
    root = Path(__file__).resolve().parents[2]
    timings = json.loads((root / "scripts/test-timings/go-windows.json").read_text(encoding="utf-8"))
    prefix = "github.com/defenseclaw/defenseclaw/"
    excluded = {
        prefix + path
        for path in ("internal/gateway", "internal/gateway/connector", "internal/gateway/connector/hookexec")
    }
    packages = sorted(set(timings["packages"]) - excluded)
    # The workflow runs the remaining packages in this many parts, one runner each.
    workflow = (root / ".github/workflows/windows-native.yml").read_text(encoding="utf-8")
    shard_count = int(re.search(r"\$remainingPackageShardCount = (\d+)", workflow).group(1))
    for index in range(shard_count):
        assert f"{{ shard: pk{index}, kind: packages, index: {index} }}" in workflow
    assert f"shard: pk{shard_count}," not in workflow
    shards = partition_packages(packages, shard_count, timings, root=root)
    control = prefix + "internal/hookpaths"
    # GAP-0749: the hookpaths program sweep (every form through Resolve on
    # native Windows, sixteen tests) and its archive table take about 20 minutes
    # on a hosted runner, more than one shard step. The package runs in parts:
    # every one of its tests is in exactly one part, no part is a whole
    # package, and no part is estimated past half the 14 minute go test timeout.
    parts = [regex for shard in shards for package, regex in shard if package == control]
    assert len(parts) >= 2 and all(parts), parts
    tests = sorted({name for _, names in discover_test_files(root / "internal/hookpaths") for name in names})
    assert check_exact_cover([regex_names(regex) for regex in parts], tests) == []
    seconds = timings["tests"]["internal/hookpaths"]
    for regex in parts:
        estimated = sum(float(seconds.get(name, seconds["*"])) for name in regex_names(regex))
        assert estimated <= 0.5 * 14 * 60, (regex, estimated)


def test_windows_remaining_package_shards_leave_room_in_their_step() -> None:
    root = Path(__file__).resolve().parents[2]
    timings = json.loads((root / "scripts/test-timings/go-windows.json").read_text(encoding="utf-8"))
    prefix = "github.com/defenseclaw/defenseclaw/"
    excluded = {
        prefix + path
        for path in ("internal/gateway", "internal/gateway/connector", "internal/gateway/connector/hookexec")
    }
    packages = sorted(set(timings["packages"]) - excluded)
    workflow = (root / ".github/workflows/windows-native.yml").read_text(encoding="utf-8")
    shard_count = int(re.search(r"\$remainingPackageShardCount = (\d+)", workflow).group(1))
    shards = partition_packages(packages, shard_count, timings, root=root)

    def planned(package: str, regex: str) -> float:
        if not regex:
            return float(timings["packages"][package])
        seconds = timings["tests"].get(package.removeprefix(prefix))
        if seconds:
            return sum(float(seconds.get(name, seconds["*"])) for name in regex_names(regex))
        files = discover_test_files(root / package.removeprefix(prefix))
        names = set(regex_names(regex))
        size = sum(path.stat().st_size for path, _ in files)
        part = sum(path.stat().st_size * len(names & set(found)) / len(found) for path, found in files)
        return float(timings["packages"][package]) * part / size

    # Windows Native CI run 42961488619 (rel/1.0.9 6f0e44c10d): pk0 was planned
    # at 726 s with internal/cli at its recorded 391 s; the package took 681 s
    # and the go test run of the part met its 1020 s step limit. internal/cli
    # runs in parts now, no package or part plans past half the step.
    # Windows Native CI run 43019588811 (rel/1.0.9 3b4c39b0a5): pk7, planned
    # at 621 s in nine shards, was cancelled at the 20 minute job timeout. A
    # job spends about 150 s before its go test step, and the step builds the
    # whole packages (about 95 s) and, for a shard with an internal/cli part,
    # that test binary (about 130 s), none of which the plan counts. No shard
    # plans past 465 s, so the job ends in about 14 minutes.
    cli = [regex for shard in shards for package, regex in shard if package == prefix + "internal/cli"]
    assert len(cli) >= 2 and all(cli), cli
    loads = [[planned(package, regex) for package, regex in shard] for shard in shards]
    assert max(max(load) for load in loads) <= 0.5 * 1020, loads
    assert max(sum(load) for load in loads) <= 465, [round(sum(load)) for load in loads]


def test_linux_remaining_package_hookpaths_runs_in_parts_under_the_race_timeout() -> None:
    root = Path(__file__).resolve().parents[2]
    timings = json.loads((root / "scripts/test-timings/go-linux.json").read_text(encoding="utf-8"))
    prefix = "github.com/defenseclaw/defenseclaw/"
    excluded = {prefix + path for path in ("internal/audit", "internal/gateway")}
    packages = sorted(set(timings["packages"]) - excluded)
    workflow = yaml.safe_load((root / ".github/workflows/ci.yml").read_text(encoding="utf-8"))
    shard_count = len(workflow["jobs"]["go-test-other"]["strategy"]["matrix"]["shard"])
    shards = partition_packages(packages, shard_count, timings, root=root)
    control = prefix + "internal/hookpaths"
    # The hookpaths program sweep and archive table take 7 to 8 minutes in the
    # race run of a hosted runner and hit the 11 minute go test timeout of the
    # remaining-package shard when the package ran whole (it was recorded at
    # 6 seconds). The package runs in parts: every one of its tests is in
    # exactly one part, no part is a whole package, and no part is estimated
    # past half the 11 minute go test timeout.
    parts = [regex for shard in shards for package, regex in shard if package == control]
    assert len(parts) >= 2 and all(parts), parts
    tests = sorted({name for _, names in discover_test_files(root / "internal/hookpaths") for name in names})
    assert check_exact_cover([regex_names(regex) for regex in parts], tests) == []
    seconds = timings["tests"]["internal/hookpaths"]
    for regex in parts:
        estimated = sum(float(seconds.get(name, seconds["*"])) for name in regex_names(regex))
        assert estimated <= 0.5 * 11 * 60, (regex, estimated)


def test_windows_gateway_and_connector_shards_fit_the_command_line() -> None:
    # Windows Native CI 43331326436, gw6: a gateway shard of 733 names was one
    # -run regex of 34,028 characters, and go.exe did not start ("The filename
    # or extension is too long", 32,767 at most). The workflow asks for
    # bounded regexes and runs one go test per line; every line fits, and
    # the lines of a shard select exactly its tests.
    root = Path(__file__).resolve().parents[2]
    workflow = (root / ".github/workflows/windows-native.yml").read_text(encoding="utf-8")
    assert "'--bounded'" in workflow and "$shardPatterns[$patternIndex]" in workflow
    timings = json.loads((root / "scripts/test-timings/go-windows.json").read_text(encoding="utf-8"))["tests"]
    counts = {
        "internal/gateway": int(re.search(r"\$nativeTestShardCount = (\d+)", workflow).group(1)),
        "internal/gateway/connector": int(re.search(r"\$connectorTestShardCount = (\d+)", workflow).group(1)),
    }
    for package, shard_count in counts.items():
        shards = partition_test_files(discover_test_files(root / package), shard_count, timings.get(package))
        for names in shards:
            patterns = bounded_regexes(names)
            assert all(len(pattern) <= MAX_RUN_PATTERN_CHARS for pattern in patterns), package
            assert sorted(name for pattern in patterns for name in regex_names(pattern)) == sorted(names)


def test_connector_matrix_gateway_parts_balance_on_the_times_of_the_matrix_run() -> None:
    # The internal/gateway matrix tests (about 600 s on the hosted runner) left
    # Connector Matrix (packages and CLI) at 950 s of its 1,200 s job (PR
    # #1456). They run in four parts, balanced on their own times (a run of
    # the matrix tests on 4 CPUs, 510.8 s).
    root = Path(__file__).resolve().parents[2]
    timings = json.loads((root / "scripts/test-timings/go-linux-connector-matrix.json").read_text(encoding="utf-8"))
    seconds = timings["tests"]["internal/gateway"]
    pattern = "Connector|Hook|CodeGuard|Telemetry|OTLP|AgentHook|Mode|Setup|Teardown|Capability|Matrix"
    files = match_test_files(discover_test_files(root / "internal/gateway"), pattern)
    parts = partition_test_files(files, 4, seconds)

    expected = sorted({name for _, names in files for name in names})
    assert check_exact_cover(parts, expected) == []
    default = seconds["*"]
    weights = [sum(seconds.get(name, default) for name in part) for part in parts]
    assert max(weights) < 1.25 * (sum(weights) / len(weights))
    assert max(weights) < 240


@pytest.mark.parametrize("goos", ["linux", "darwin", "windows"])
def test_built_files_keeps_the_test_files_go_list_builds(goos: str, monkeypatch: pytest.MonkeyPatch) -> None:
    # A guarded part (go_test_report.py --expect-run) must not expect the tests
    # of a file its platform does not build, such as a _windows_test.go file
    # on Linux.
    import shutil
    import subprocess

    if shutil.which("go") is None:
        pytest.skip("needs the go command")
    gateway = Path(__file__).resolve().parents[2] / "internal/gateway"
    monkeypatch.setenv("GOOS", goos)
    listing = subprocess.run(["go", "list", "-json", "."], cwd=gateway, check=True, capture_output=True, text=True)
    package = json.loads(listing.stdout)
    listed = set(package.get("TestGoFiles", [])) | set(package.get("XTestGoFiles", []))
    discovered = discover_test_files(gateway)
    built = {path.name for path, _ in go_test_shards.built_test_files(discovered, gateway)}

    assert built == {path.name for path, _ in discovered} & listed
    left_out = {"linux": "_windows_test.go", "darwin": "_linux_test.go", "windows": "_darwin_test.go"}[goos]
    assert not any(name.endswith(left_out) for name in built)
    assert any(name.endswith(f"_{goos}_test.go") for name in built)
    # Without --built-files every file stays (the connector parts).
    assert len(discovered) > len(built)


def test_a_slow_test_the_first_timings_do_not_name_weighs_a_later_file_scaled(tmp_path: Path) -> None:
    # GAP-1547: darwin gateway part 5 of CI 44412520162 ran 15 new
    # TestCDFolderJudgesTheStatementsAfterADynamicStep* tests (about 20 s each
    # on macOS, 0.2 s "*" in go-darwin.json) and hit its 10m timeout. A slow
    # test go-darwin.json does not name yet weighs its Linux time scaled by
    # how the two files time the tests both name.
    shared = {f"TestShared{index}": 10.0 + index for index in range(10)}
    darwin = {"tests": {"pkg/a": {**shared, "*": 0.2}}}
    linux = {
        "tests": {
            "pkg/a": {
                **{name: 4 * seconds for name, seconds in shared.items()},
                "TestNew": 100.0,
                "TestQuick": 1.0,
                "*": 0.3,
            }
        }
    }
    merged = package_test_seconds([darwin, linux], "pkg/a")
    assert merged["TestNew"] == 25.0
    assert "TestQuick" not in merged and merged["*"] == 0.2
    assert {name: merged[name] for name in shared} == shared
    # Under FALLBACK_MIN_PAIRS shared tests the later time counts as it is.
    few = {"tests": {"pkg/a": {"TestShared0": 10.0, "*": 0.2}}}
    assert package_test_seconds([few, linux], "pkg/a")["TestNew"] == 100.0
    assert package_test_seconds([darwin], "pkg/a") is darwin["tests"]["pkg/a"]


def test_windows_gateway_jobs_plan_inside_their_job_budget() -> None:
    # GAP-1546: gwN runs shard N of the gateway package, then shard N of the
    # connector package, inside its 20-minute job; job set-up and the two go
    # test builds take about 5 minutes. On Windows Native CI 44412520021 the
    # 20 jobs averaged 17 minutes and gw15 (770 s of gateway tests) was
    # cancelled in its connector part. Planned on the recorded times, every
    # job keeps at most 660 s of tests and the jobs average at most 540 s,
    # room for the tests batches add. With the 62 gateway tests no CI run
    # had timed now timed (GAP-1295), 28 jobs averaged 576 s; 32 plan 504 s.
    # The gateway (gwN) and connector (cnN) parts have their own runners
    # since one runner running both took 14 to 18 minutes (Windows Native CI
    # 44948629287): 32 gateway shards plan at most 419 s (its largest test,
    # the floor) and 18 connector shards at most 335 s (GAP-2145: three
    # GAP-1923 tests of 85 to 156 s each had no recorded time and all landed
    # in cn4, 650 s of its 660 s; 16 shards planned on the refreshed times
    # left 35% at best, 18 leave 43%).
    import json

    root = Path(__file__).resolve().parents[2]
    workflow = (root / ".github/workflows/windows-native.yml").read_text(encoding="utf-8")
    timings = json.loads((root / "scripts/test-timings/go-windows.json").read_text(encoding="utf-8"))["tests"]
    for package, prefix, kind, variable in (
        ("internal/gateway", "gw", "gateway", "nativeTestShardCount"),
        ("internal/gateway/connector", "cn", "connector", "connectorTestShardCount"),
    ):
        shard_count = int(re.search(rf"\${variable} = (\d+)", workflow).group(1))
        matrix = re.findall(rf"\{{ shard: {prefix}(\d+), kind: {kind}, index: (\d+) \}}", workflow)
        assert [(int(name), int(index)) for name, index in matrix] == [(index, index) for index in range(shard_count)]
        tests = timings[package]
        weigh = weigher_of(tests)
        jobs = [
            sum(weigh(name) for name in names)
            for names in partition_test_files(discover_test_files(root / package), shard_count, tests)
        ]
        assert max(jobs) <= 480, (package, [round(seconds) for seconds in jobs])
        assert sum(jobs) / shard_count <= 420, (package, round(sum(jobs) / shard_count))
        if kind == "connector":
            # GAP-2145: each cnN runs its tests under go test -timeout=11m
            # (660 s); the go test build and link take about 45 s more. Keep
            # 35% of the timeout free, so a slow hosted runner (up to a third
            # slower) still ends in time.
            assert max(jobs) + 45 <= 0.65 * 11 * 60, [round(seconds) for seconds in jobs]


def test_plain_gateway_shards_plan_on_plain_times() -> None:
    # substrate-1 GAP-1107: the plain 16-shard gateway gate planned on the
    # -race times of go-linux.json, where the GAP-0429 stream tests weigh
    # 17-25 s but take 53-69 s plain (they run larger plain-only tables);
    # the planner put seven of them in one shard, which ran 753 s at
    # GOMAXPROCS=4 on dc-build-1 (three shards over go test's 600 s default
    # timeout). Planned on go-linux-plain.json first, the same run measured
    # every shard under 600 s. Keep the plain file recording those tests and
    # the heaviest plan inside 560 s (the 600 s default less room for the
    # test binary's start and a slower box). 1.0.11 grew the package to
    # 9,824 planned plain seconds (one plain run of every gateway test, 16
    # shards at GOMAXPROCS=4 on dc-build-1, 2026-11-29: 554-706 s a shard):
    # 16 shards plan 614 s each, 18 plan 546 s. The measured 1.0.12 race
    # timings of new tests feed the plain plan when a plain measurement is
    # absent; 18 shards now exceed the 560 s bound, so plan 20. The 1.0.12
    # race refresh of 2026-12-07 (new tests up to 270 s -race, weighed here
    # until a plain run records them) put 20 at 562 s, so plan 21.
    root = Path(__file__).resolve().parents[2]
    plain, linux = (
        json.loads((root / "scripts/test-timings" / name).read_text(encoding="utf-8"))
        for name in ("go-linux-plain.json", "go-linux.json")
    )
    recorded = plain["tests"]["internal/gateway"]
    for name in ("TestGAP0429StreamedSecretHeldPassthrough", "TestGAP0429StreamedSecretHeldRawForward"):
        assert recorded[name] >= linux["tests"]["internal/gateway"][name], name
    tests = package_test_seconds([plain, linux], "internal/gateway")
    weigh = weigher_of(tests)
    shards = partition_test_files(discover_test_files(root / "internal/gateway"), 21, tests)
    jobs = [sum(weigh(name) for name in names) for names in shards]
    assert max(jobs) <= 560, [round(seconds) for seconds in jobs]


def test_test_timing_files_have_no_duplicate_keys() -> None:
    # json.loads keeps the last of two equal keys, so a duplicate made by a merge
    # silently replaces a recorded time.
    root = Path(__file__).resolve().parents[2]
    files = sorted((root / "scripts/test-timings").glob("*.json"))
    assert files

    def reject_duplicates(pairs):
        keys = [key for key, _ in pairs]
        duplicates = sorted({key for key in keys if keys.count(key) > 1})
        assert not duplicates, duplicates
        return dict(pairs)

    for path in files:
        json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=reject_duplicates)
