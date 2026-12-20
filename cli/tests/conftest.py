"""Pytest compatibility for the Click versions DefenseClaw supports."""

from __future__ import annotations

import os
import sys
from contextlib import contextmanager
from pathlib import Path

import pytest
from click.testing import CliRunner, Result

from tests.environment import isolated_home_env

_ORIGINAL_ISOLATION = CliRunner.isolation
_ORIGINAL_STDERR_GETTER = Result.stderr.fget


@contextmanager
def _isolation_compat(self, *args, **kwargs):
    """Normalize Click 8.1's two-stream isolation tuple to Click 8.2+ shape."""
    with _ORIGINAL_ISOLATION(self, *args, **kwargs) as streams:
        if len(streams) == 2:
            out, err = streams
            yield out, err, None
        else:
            yield streams


def _stderr_compat(self):
    """Return an empty stderr string when Click mixed stderr into stdout."""
    try:
        return _ORIGINAL_STDERR_GETTER(self)
    except ValueError as exc:
        if "stderr not separately captured" not in str(exc):
            raise
        return ""


CliRunner.isolation = _isolation_compat
Result.stderr = property(_stderr_compat)

for _stream in (sys.stdout, sys.stderr):
    _reconfigure = getattr(_stream, "reconfigure", None)
    if _reconfigure is not None:
        _reconfigure(encoding="utf-8")


def _set_windows_identity(setenv, home: Path) -> None:
    """Point every Windows user-state root at one disposable home."""
    home.mkdir(parents=True, exist_ok=True)
    for name, value in isolated_home_env(home).items():
        setenv(name, value)


@pytest.fixture
def own_pids_outside_fake_listings(monkeypatch: pytest.MonkeyPatch) -> None:
    """Keep the pid and parent pid of this test process out of any fake process listing.

    The Windows Hermes probe skips its own pid and parent pid, and the tests
    feed it listings with small fixed pids; a runner whose pytest process or
    parent holds one of them would see that row skipped.
    """
    monkeypatch.setattr(os, "getpid", lambda: 900001)
    monkeypatch.setattr(os, "getppid", lambda: 900002)


@pytest.fixture
def openclaw_proxy_topology(monkeypatch: pytest.MonkeyPatch) -> None:
    """Resolve OpenClaw's topology as on Linux and macOS: model traffic through the guardrail proxy.

    On native Windows OpenClaw runs in native plugin hook mode with no
    guardrail proxy (``platform_support.uses_guardrail_proxy``), so the
    fail-mode provenance, the setup version gate and the doctor's guardrail
    rows differ there. Tests of the proxy topology use this fixture so they
    assert the same thing on every runner; every caller imports
    ``uses_guardrail_proxy`` at call time. An explicit ``os_name`` still wins.
    """
    from defenseclaw import platform_support

    resolve = platform_support.uses_guardrail_proxy
    monkeypatch.setattr(
        platform_support,
        "uses_guardrail_proxy",
        lambda name, os_name=None: resolve(name, "linux" if os_name is None else os_name),
    )


@pytest.fixture(autouse=True)
def _isolated_windows_identity(tmp_path_factory, monkeypatch: pytest.MonkeyPatch):
    """Keep tests away from the developer's real Windows profile.

    Windows home discovery consults USERPROFILE and HOMEDRIVE/HOMEPATH rather
    than HOME.  A large part of this suite intentionally redirects HOME, so
    mirror those later redirects as well when they use pytest's monkeypatch.
    Tests that need a deliberately mixed identity can still set the individual
    variables after setting HOME.
    """
    if os.name != "nt":
        yield
        return

    original_setenv = monkeypatch.setenv
    _set_windows_identity(original_setenv, tmp_path_factory.mktemp("windows-identity"))

    def setenv(self, name: str, value: str, prepend: str | None = None) -> None:
        original_setenv(self, name, value, prepend=prepend)
        if name == "HOME":
            _set_windows_identity(
                lambda key, item: original_setenv(self, key, item),
                Path(value),
            )

    original_setenv = pytest.MonkeyPatch.setenv
    monkeypatch.setattr(pytest.MonkeyPatch, "setenv", setenv)
    yield


@pytest.fixture(autouse=True)
def _no_ambient_user_home(tmp_path_factory, monkeypatch: pytest.MonkeyPatch):
    """Start every test in an empty user home (GAP-0457).

    Setup and uninstall commands read the connector roster from the account's
    config.yaml and connector folders. A shared build box (or a developer
    machine) has a real ~/.defenseclaw with another connector set up, so the
    setup-guardrail and uninstall tests refused with "Claude Code is not set
    up here (set up: openclaw)", while CI, whose home is empty, passed.
    Tests that need a home (or a DefenseClaw/connector home) still set it
    after this fixture runs, and win.
    """
    if os.name == "nt":
        return  # _isolated_windows_identity covers the Windows profile variables
    monkeypatch.setenv("HOME", str(tmp_path_factory.mktemp("empty-home")))
    for name in (
        "DEFENSECLAW_HOME",
        "DEFENSECLAW_CONFIG",
        "CODEX_HOME",
        "CLAUDE_CONFIG_DIR",
        "HERMES_HOME",
    ):
        monkeypatch.delenv(name, raising=False)


# The modules that test the Windows launcher preflight, or fake the launcher it probes.
_LAUNCHER_PREFLIGHT_MODULES = frozenset({
    "test_cmd_setup_multi_connector",
    "test_cmd_setup_codex_claudecode_alias",
    "test_cmd_setup_fu_phase2",
})


@pytest.fixture(autouse=True)
def _setup_tests_need_no_installed_hook_launcher(request, monkeypatch: pytest.MonkeyPatch):
    """Setup refuses a per-user restart on a Windows host that has no usable
    defenseclaw-hook.exe; a CI runner has none, so the tests of setup flows
    that are about something else run past the preflight. The tests of the
    preflight itself keep it."""
    if os.name != "nt" or request.module.__name__.rpartition(".")[2] in _LAUNCHER_PREFLIGHT_MODULES:
        return
    from defenseclaw.commands import cmd_setup

    monkeypatch.setattr(cmd_setup, "_windows_hook_launcher_setup_refusal", lambda *_args, **_kwargs: "")


@pytest.fixture(autouse=True)
def _inject_supported_connector_host(request, monkeypatch: pytest.MonkeyPatch):
    """Run platform-neutral connector behavior tests on an explicit host."""
    if request.node.get_closest_marker("supported_connector_host") is None:
        return

    from defenseclaw import platform_support
    from defenseclaw.commands import cmd_setup

    monkeypatch.setattr(platform_support, "host_os", lambda: "linux")

    def expand_connector_choices(command) -> None:
        for parameter in getattr(command, "params", ()):
            if isinstance(getattr(parameter, "type", None), cmd_setup._PlatformConnectorChoice):
                monkeypatch.setattr(
                    parameter.type,
                    "choices",
                    list(cmd_setup._CONNECTOR_NAMES_FALLBACK),
                )
        for child in getattr(command, "commands", {}).values():
            expand_connector_choices(child)

    expand_connector_choices(cmd_setup.setup)


@pytest.fixture(autouse=True)
def _doctor_run_scope_closed():
    """The Doctor run scope is module state that a test calling the command body
    directly (no Click context to close it) leaves open; the next test to read the
    discovery evidence would then be handed what an earlier test cached for its folder."""
    def close() -> None:
        module = sys.modules.get("defenseclaw.doctor_health")
        if module is not None:
            module.end_installed_version_run()

    close()
    yield
    close()


@pytest.fixture(autouse=True)
def _config_writer_python_validation(monkeypatch: pytest.MonkeyPatch):
    """Validate config writes with the Python checks, not a host gateway binary.

    A developer or CI host may have an older ``defenseclaw-gateway`` on PATH,
    which would judge this tree's config schema.
    """
    from defenseclaw import config_writer

    monkeypatch.setattr(config_writer, "_use_go_validator", lambda: False)


_GATEWAY_TOKEN_ENV_NAMES = ("DEFENSECLAW_GATEWAY_TOKEN", "OPENCLAW_GATEWAY_TOKEN")


@pytest.fixture(autouse=True)
def _gateway_token_env_restored():
    """Give every test the gateway token variables it started with.

    Production code writes these into ``os.environ`` on purpose (the
    ``.env`` loader, Doctor's token rotation, setup's token writes), and some
    tests assign them directly. Under ``--dist=worksteal`` the value one test
    left behind reached a later, unrelated test on the same worker, whose
    Doctor then reported a CLI-vs-daemon token mismatch.
    """
    saved = {name: os.environ.get(name) for name in _GATEWAY_TOKEN_ENV_NAMES}
    yield
    for name, value in saved.items():
        if value is None:
            os.environ.pop(name, None)
        else:
            os.environ[name] = value


@pytest.fixture(autouse=True)
def _config_v9_migration_stand_in(monkeypatch: pytest.MonkeyPatch):
    """Stand in for ``defenseclaw-gateway config migrate --to 9`` and ``--to 10``.

    The migration itself is Go (internal/config/migrate_v9.go, tested
    there); a Python test that runs ``migrate`` on a config_version 8 file
    gets only the version bump instead of whatever gateway binary the host
    has.
    """
    import re

    from defenseclaw import config_inspect

    def migrate(*, config_path: str, dry_run: bool = False, ack: bool = False, gateway_binary=None):
        if ack:
            return {}
        path = Path(config_path)
        text = path.read_text(encoding="utf-8")
        migrated = re.sub(r"(?m)^config_version:[ \t]*8\b", "config_version: 9", text, count=1)
        changed = migrated != text
        if changed and not dry_run:
            path.write_text(migrated, encoding="utf-8")
        record = {"from_version": 8 if changed else 9, "to_version": 9, "moved": [], "conflicts": []}
        return {"migrated": changed and not dry_run, "dry_run": dry_run, "written": [], "record": record}

    def migrate_v10(*, config_path: str, dry_run: bool = False, gateway_binary=None):
        # The Go step (internal/config/migrate_v10.go, tested there): an 8 file
        # gets 8 -> 9 first; a 9 file has openshell: mapped to sandbox: as the
        # loader maps it in memory, plus the version.
        import yaml
        from defenseclaw import sandbox_keys

        prior = migrate(config_path=config_path, dry_run=dry_run)
        path = Path(config_path)
        text = path.read_text(encoding="utf-8")
        if dry_run and prior["record"]["from_version"] == 8:
            text = re.sub(r"(?m)^config_version:[ \t]*8\b", "config_version: 9", text, count=1)
        document = yaml.safe_load(text) or {}
        changed = isinstance(document, dict) and document.get("config_version") == 9
        enterprise = document.get("enterprise") if changed else None
        if changed and "openshell" not in document and not (isinstance(enterprise, dict) and "openshell" in enterprise):
            # Nothing to move: only the version line, so the file keeps its bytes otherwise.
            if not dry_run:
                path.write_text(re.sub(r"(?m)^config_version:[ \t]*9\b", "config_version: 10", text, count=1),
                                encoding="utf-8")
        elif changed:
            enabled = isinstance(document.get("openshell"), dict) and "enabled" in document["openshell"]
            document = sandbox_keys.map_legacy_sandbox_document(document)
            if enabled:
                document["sandbox"] = {"enabled": document["sandbox"].pop("enabled"), "backend": "openshell",
                                       **document["sandbox"]}
            document["config_version"] = 10
            if not dry_run:
                path.write_text(yaml.safe_dump(document, sort_keys=False), encoding="utf-8")
        record = {"from_version": 9 if changed else 10, "to_version": 10, "moved": [], "conflicts": []}
        result = {"migrated": changed and not dry_run, "dry_run": dry_run, "written": [], "record": record}
        if prior["record"]["from_version"] == 8:
            result["prior_record"] = prior["record"]
        return result

    monkeypatch.setattr(config_inspect, "migrate_config_v9", migrate)
    monkeypatch.setattr(config_inspect, "migrate_config_v10", migrate_v10)


@pytest.fixture(autouse=True)
def _private_api_port_claims(tmp_path_factory, monkeypatch: pytest.MonkeyPatch):
    """Keep first-run port claims (GAP-1462) out of the shared /var/tmp."""
    from defenseclaw import bootstrap

    monkeypatch.setattr(bootstrap, "_API_PORT_CLAIM_DIR", str(tmp_path_factory.mktemp("port-claims")))


@pytest.fixture(autouse=True)
def _no_shared_hook_temp_dirs(monkeypatch: pytest.MonkeyPatch):
    """Keep uninstall from sweeping the host's real temp folders (GAP-1411)."""
    from defenseclaw.commands import cmd_uninstall

    monkeypatch.setattr(cmd_uninstall, "_hook_temp_roots", lambda: ())


@pytest.fixture(autouse=True)
def _no_host_gateway_listener(monkeypatch: pytest.MonkeyPatch):
    """Keep doctor's API-port ownership checks off the host's real sockets.

    A host running its own gateway on the default API port (a shared dev box)
    made doctor report "held by PID ..., not by this account's gateway", and
    every sidecar, legacy-sandbox and gateway-repair test failed there. Tests
    that exercise ownership patch these themselves or call the readers that
    take an explicit proc root.
    """
    from defenseclaw.commands import cmd_doctor
    from defenseclaw.doctor_gateway import ListenerEvidence

    monkeypatch.setattr(cmd_doctor, "_linux_foreign_listener_accounts", lambda *_args, **_kwargs: "")
    monkeypatch.setattr(
        cmd_doctor,
        "_managed_gateway_listener_evidence",
        lambda *_args, **_kwargs: ListenerEvidence("missing"),
    )


@pytest.fixture(autouse=True)
def _no_live_cli_observability(monkeypatch: pytest.MonkeyPatch):
    """Keep the CLI's canonical audit events off whatever listens on the API port.

    A config set or unset that saved its change then sent its audit event to
    the configured API port. On a shared build box another checkout's
    gateway (or a race test) can hold that port and answer ambiguously, so
    full -n6/-n8 suites failed at different audit-ack sites while each file
    passed alone (GAP-1336). Every in-process event now sees the same thing
    as a host with no gateway: a definite pre-connect failure. Tests that
    exercise the transport patch ``defenseclaw.logger.OrchestratorClient``
    (or the session of a real client) themselves.
    """
    from defenseclaw import gateway, logger

    class _NoGateway:
        def __init__(self, *_args, **_kwargs) -> None:
            return

        def emit_cli_observability(self, _payload) -> None:
            raise gateway.GatewayNotRunningError("test isolation: no gateway")

        def close(self) -> None:
            return

    monkeypatch.setattr(logger, "OrchestratorClient", _NoGateway)


@pytest.fixture(autouse=True)
def _no_live_gateway_policy_reload(monkeypatch: pytest.MonkeyPatch):
    """Keep ``policy activate`` (reload on by default) off any real gateway.

    Tests share a Mac with developer gateways on the default API port; a
    stray POST /policy/reload must never reach one. Tests that exercise the
    reload path monkeypatch ``OrchestratorClient.reload_policy`` themselves.
    """
    import requests
    from defenseclaw import gateway

    def _unreachable(self):
        raise requests.ConnectionError("test isolation: no gateway")

    monkeypatch.setattr(gateway.OrchestratorClient, "reload_policy", _unreachable)


@pytest.fixture(autouse=True)
def _no_installed_rule_loader(monkeypatch: pytest.MonkeyPatch):
    """Keep an installed Go rule loader out of tests that only read a custom pack entry.

    ``policy_catalog.custom_pack_check`` asks ``defenseclaw-gateway rulepack
    validate`` (through ``policy_catalog._loader_verdict``) whether a
    ``guardrail.custom_packs`` folder loads and matches its pin. A gateway
    binary installed on the test host must not decide those tests; they see
    an unavailable verdict unless they install a stand-in
    (``tests/test_gap0632_custom_pack_error.py``). Only that one reader is
    replaced: ``rulepack_validation`` itself stays real for its own bridge tests.
    """
    from defenseclaw import policy_catalog

    monkeypatch.setattr(policy_catalog, "_loader_verdict", lambda _path: None)


@pytest.fixture(autouse=True)
def _no_live_package_registry(monkeypatch: pytest.MonkeyPatch):
    """Keep the provider identity check off the real npm registry.

    A release without a pinned digest is confirmed against the registry; tests
    that exercise that path serve their own answers through ``_registry_get``.
    """
    from defenseclaw.scanner.plugin_scanner import vendor_identity

    def _offline(url, limit):
        raise OSError("test isolation: no package registry")

    monkeypatch.setattr(vendor_identity, "_registry_get", _offline)
    monkeypatch.setattr(vendor_identity, "_registry_digests", {})
