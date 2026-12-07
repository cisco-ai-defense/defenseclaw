# Copyright 2026 Cisco Systems, Inc. and its affiliates
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# SPDX-License-Identifier: Apache-2.0

"""Tests for :mod:`defenseclaw.gateway` — the gateway-binary resolver.

The resolver fixed a concrete UX bug where ``defenseclaw tui`` failed
in the shell that just finished ``make all``.  These tests pin down
the resolution order, including the native Windows sibling boundary,
so a future refactor can't silently regress it.
"""

from __future__ import annotations

import os
import stat
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest.mock import patch

from defenseclaw import gateway, gateway_path


class ResolveGatewayBinaryTests(unittest.TestCase):
    def setUp(self) -> None:
        # Work in a tmp dir so the "canonical fallback" branch doesn't
        # accidentally hit a real ~/.local/bin/defenseclaw-gateway the
        # developer happens to have installed.
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)

        # Move the canonical install dir into the sandbox for the
        # duration of each test.  Patching a module-level constant is
        # the simplest way to redirect both canonical_install_path() and
        # the fallback lookup inside resolve_gateway_binary().
        self._orig_install_dir = gateway_path._CANONICAL_INSTALL_DIR
        gateway_path._CANONICAL_INSTALL_DIR = self._tmp.name
        self.addCleanup(
            lambda: setattr(
                gateway_path,
                "_CANONICAL_INSTALL_DIR",
                self._orig_install_dir,
            )
        )

        # Scrub the env override — real CI envs occasionally set it.
        self._env_backup = os.environ.pop("DEFENSECLAW_GATEWAY_BIN", None)
        self._install_root_backup = os.environ.pop("DEFENSECLAW_INSTALL_ROOT", None)
        self.addCleanup(self._restore_env)

    def _restore_env(self) -> None:
        if self._env_backup is not None:
            os.environ["DEFENSECLAW_GATEWAY_BIN"] = self._env_backup
        else:
            os.environ.pop("DEFENSECLAW_GATEWAY_BIN", None)
        if self._install_root_backup is not None:
            os.environ["DEFENSECLAW_INSTALL_ROOT"] = self._install_root_backup
        else:
            os.environ.pop("DEFENSECLAW_INSTALL_ROOT", None)

    def _make_executable(self, path: str) -> None:
        """Create an empty file at *path* with the exec bit set."""
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as f:
            f.write("#!/bin/sh\n")
        os.chmod(path, os.stat(path).st_mode | stat.S_IXUSR)

    @unittest.skipUnless(os.name == "nt", "native Windows package contract")
    def test_packaged_windows_sibling_wins_over_override_and_path(self):
        root = os.path.join(self._tmp.name, "DefenseClaw")
        python = os.path.join(root, "runtime", "python", "python.exe")
        sibling = os.path.join(root, "bin", "defenseclaw-gateway.exe")
        self._make_executable(python)
        self._make_executable(sibling)
        os.environ["DEFENSECLAW_INSTALL_ROOT"] = root
        os.environ["DEFENSECLAW_GATEWAY_BIN"] = os.path.join(self._tmp.name, "override.exe")

        with (
            patch.object(gateway.sys, "executable", python),
            patch.object(gateway.shutil, "which", return_value=os.path.join(self._tmp.name, "path.exe")),
        ):
            self.assertEqual(gateway.resolve_gateway_binary(), os.path.abspath(sibling))

    @unittest.skipUnless(os.name == "nt", "native Windows package contract")
    def test_packaged_windows_root_requires_matching_embedded_python(self):
        root = os.path.join(self._tmp.name, "DefenseClaw")
        sibling = os.path.join(root, "bin", "defenseclaw-gateway.exe")
        self._make_executable(sibling)
        override = os.path.join(self._tmp.name, "override.exe")
        os.environ["DEFENSECLAW_INSTALL_ROOT"] = root
        os.environ["DEFENSECLAW_GATEWAY_BIN"] = override

        with patch.object(gateway.sys, "executable", os.path.join(self._tmp.name, "foreign-python.exe")):
            self.assertEqual(gateway.resolve_gateway_binary(), override)

    @unittest.skipUnless(os.name == "nt", "native Windows package contract")
    def test_packaged_windows_missing_sibling_fails_closed(self):
        root = os.path.join(self._tmp.name, "DefenseClaw")
        python = os.path.join(root, "runtime", "python", "python.exe")
        self._make_executable(python)
        os.environ["DEFENSECLAW_INSTALL_ROOT"] = root
        os.environ["DEFENSECLAW_GATEWAY_BIN"] = os.path.join(self._tmp.name, "override.exe")

        with (
            patch.object(gateway.sys, "executable", python),
            patch.object(gateway.shutil, "which", return_value=os.path.join(self._tmp.name, "path.exe")),
        ):
            self.assertIsNone(gateway.resolve_gateway_binary())

    def test_env_override_wins_over_path_and_fallback(self):
        # Override wins even when the canonical path would also resolve:
        # packagers rely on this to vendor the binary elsewhere.
        canonical = gateway.canonical_install_path()
        self._make_executable(canonical)

        override = os.path.join(self._tmp.name, "custom-gw")
        self._make_executable(override)
        os.environ["DEFENSECLAW_GATEWAY_BIN"] = override

        with patch.object(gateway.shutil, "which", return_value="/from/path/gw"):
            self.assertEqual(gateway.resolve_gateway_binary(), override)

    def test_env_override_is_returned_verbatim_even_if_missing(self):
        # Honour the override even when the file is missing so the real
        # exec error surfaces to the user instead of a generic "not
        # found" — much easier to debug a "no such file" from the
        # caller than our opaque fallback.
        override = os.path.join(self._tmp.name, "does-not-exist")
        os.environ["DEFENSECLAW_GATEWAY_BIN"] = override

        with patch.object(gateway.shutil, "which", return_value=None):
            self.assertEqual(gateway.resolve_gateway_binary(), override)

    def test_path_wins_when_no_override(self):
        with patch.object(gateway.shutil, "which", return_value="/opt/bin/defenseclaw-gateway"):
            self.assertEqual(
                gateway.resolve_gateway_binary(),
                "/opt/bin/defenseclaw-gateway",
            )

    def test_falls_back_to_canonical_when_path_empty(self):
        # The bug this helper was written to fix: just-installed binary
        # at ~/.local/bin that isn't on PATH yet.
        canonical = gateway.canonical_install_path()
        self._make_executable(canonical)

        with patch.object(gateway.shutil, "which", return_value=None):
            self.assertEqual(gateway.resolve_gateway_binary(), canonical)

    def test_a_launcher_sibling_is_found_without_path(self):
        # GAP-0253: a CI job ran ~/.local/bin/defenseclaw with a bare PATH and
        # its own HOME, and the gateway next to it was "not installed".
        launcher_dir = os.path.join(self._tmp.name, "launcher")
        launcher = os.path.join(launcher_dir, "defenseclaw")
        sibling = os.path.join(launcher_dir, os.path.basename(gateway.canonical_install_path()))
        self._make_executable(launcher)
        self._make_executable(sibling)
        with patch.object(gateway.shutil, "which", return_value=None):
            with patch.object(gateway.sys, "argv", [launcher, "sandbox", "policy", "test"]):
                self.assertEqual(gateway.resolve_gateway_binary(), sibling)
            with patch.object(gateway.sys, "argv", [os.path.join(launcher_dir, "pytest")]):
                self.assertIsNone(gateway.resolve_gateway_binary())

    def test_the_gateway_beside_this_launcher_wins_over_an_older_one_on_path(self):
        # GAP-0099: a terminal opened before the install listed the 0.8.x Setup
        # bin first; its gateway rejected this release's config.
        launcher_dir = os.path.join(self._tmp.name, "launcher")
        launcher = os.path.join(launcher_dir, "defenseclaw")
        sibling = os.path.join(launcher_dir, os.path.basename(gateway.canonical_install_path()))
        older = os.path.join(self._tmp.name, "older", "defenseclaw-gateway")
        for path in (launcher, sibling, older):
            self._make_executable(path)
        with patch.object(gateway.shutil, "which", return_value=older):
            with patch.object(gateway.sys, "argv", [launcher, "init"]):
                self.assertEqual(gateway.resolve_gateway_binary(), sibling)
                self.assertEqual(gateway.path_gateway(), sibling)
            # Not run as a defenseclaw launcher: PATH decides, as before.
            with patch.object(gateway.sys, "argv", [os.path.join(launcher_dir, "pytest")]):
                self.assertEqual(gateway.resolve_gateway_binary(), older)
                self.assertEqual(gateway.path_gateway(), older)

    def test_the_installer_venv_resolves_its_own_gateway_before_path(self):
        # GAP-0099: the per-user installer's native launcher runs the CLI from
        # <data>/.venv/Scripts/defenseclaw; the gateway stays in the bin folder.
        canonical = gateway.canonical_install_path()
        launcher_name = "defenseclaw" + (".exe" if os.name == "nt" else "")
        self._make_executable(canonical)
        self._make_executable(os.path.join(os.path.dirname(canonical), launcher_name))
        data = os.path.join(self._tmp.name, "data")
        os.makedirs(os.path.join(data, "installer"))
        scripts = os.path.join(data, ".venv", "Scripts", "defenseclaw")
        older = os.path.join(self._tmp.name, "older", "defenseclaw-gateway")
        self._make_executable(older)
        with (
            patch.object(gateway.shutil, "which", return_value=older),
            patch.object(gateway.sys, "argv", [scripts, "init"]),
        ):
            with patch.object(gateway.sys, "prefix", os.path.join(data, ".venv")):
                self.assertEqual(gateway.resolve_gateway_binary(), canonical)
            # A project's own .venv (no installer folder beside it) is not the installer's: PATH decides.
            os.makedirs(os.path.join(self._tmp.name, "project"))
            with patch.object(gateway.sys, "prefix", os.path.join(self._tmp.name, "project", ".venv")):
                self.assertEqual(gateway.resolve_gateway_binary(), older)
            # No installer launcher beside the gateway (a bare copy): PATH decides.
            os.unlink(os.path.join(os.path.dirname(canonical), launcher_name))
            with patch.object(gateway.sys, "prefix", os.path.join(data, ".venv")):
                self.assertEqual(gateway.resolve_gateway_binary(), older)

    @unittest.skipIf(os.name == "nt", "the managed runtime descriptor is a Linux and macOS contract")
    def test_managed_host_falls_back_to_the_package_gateway(self):
        # GAP-0168: an administrator's shell has the managed gateway on no
        # PATH, and "run defenseclaw upgrade" is not an answer there.
        packaged = os.path.join(self._tmp.name, "defenseclaw-gateway")
        self._make_executable(packaged)
        descriptor = "/opt/cisco/defenseclaw/etc/managed-runtime.json"
        with (
            patch.object(gateway.shutil, "which", return_value=None),
            patch.dict(gateway._MANAGED_GATEWAY_BINARIES, {descriptor: packaged}),
            patch("defenseclaw.upgrade_shim.managed_descriptor", return_value=descriptor),
        ):
            self.assertEqual(gateway.resolve_gateway_binary(), packaged)

    def test_returns_none_when_nothing_resolves(self):
        # Canonical dir exists (it's the tmpdir) but no binary inside.
        with patch.object(gateway.shutil, "which", return_value=None):
            self.assertIsNone(gateway.resolve_gateway_binary())

    @unittest.skipIf(os.name == "nt", "Windows executable admission does not use POSIX execute bits")
    def test_canonical_fallback_requires_exec_bit(self):
        # A stray non-executable file at the canonical path must not
        # masquerade as a working binary.
        canonical = gateway.canonical_install_path()
        with open(canonical, "w") as f:
            f.write("not an executable")
        # Explicitly strip any exec bit that the umask may have granted.
        os.chmod(canonical, 0o644)

        with patch.object(gateway.shutil, "which", return_value=None):
            self.assertIsNone(gateway.resolve_gateway_binary())


class OrchestratorClientWireFormatTests(unittest.TestCase):
    """Tests that pin the exact HTTP request the OrchestratorClient
    sends for the AI-discovery endpoints.

    These tests caught two production bugs (from the
    dedup-evidence-confidence review):

    * F1 — the validate endpoint posted ``Content-Type: application/x-yaml``
      which the sidecar's CSRF gate rejects with HTTP 415. Pre-fix
      this was 100% broken in production but the unit tests stubbed
      the client entirely.
    * F3 — ``ai_usage_component_locations`` / ``_history`` interpolated
      ``ecosystem`` and ``name`` straight into the URL via f-string,
      so any name with ``/``, ``?``, ``#``, ``%``, or whitespace
      produced a malformed URL.
    """

    def test_session_does_not_trust_environment_proxy_configuration(self):
        with patch.dict(
            os.environ,
            {
                "HTTP_PROXY": "http://127.0.0.1:9",
                "HTTPS_PROXY": "http://127.0.0.1:9",
            },
        ):
            client = gateway.OrchestratorClient(token="gateway-secret")

        self.assertIs(client._session.trust_env, False)

    @unittest.skipIf(os.name == "nt", "the POSIX helper path is checked by uid and mode")
    def test_connected_socket_proof_refuses_symlinked_helper(self):
        with tempfile.TemporaryDirectory() as home:
            binary_dir = os.path.join(home, ".local", "bin")
            os.makedirs(binary_dir, mode=0o700)
            binary = os.path.join(binary_dir, "defenseclaw-gateway")
            marker = os.path.join(home, "foreign-helper-ran")
            foreign = os.path.join(home, "foreign-helper")
            with open(foreign, "w", encoding="utf-8") as stream:
                stream.write(f"#!/bin/sh\nprintf reached > '{marker}'\n")
            os.chmod(foreign, 0o700)
            os.symlink(foreign, binary)

            class ConnectedSocket:
                def getpeername(self):
                    return ("127.0.0.1", 18970)

                def getsockname(self):
                    return ("127.0.0.1", 43000)

            with (
                patch.object(gateway, "canonical_install_path", return_value=binary),
                patch("defenseclaw.upgrade_shim.managed_descriptor", return_value=""),
            ):
                with self.assertRaises(gateway.GatewayListenerNotOwnedError):
                    gateway._verify_connected_gateway_socket(ConnectedSocket(), "127.0.0.1", 18970)
            self.assertFalse(os.path.exists(marker))

    def test_redirect_refusal_is_a_session_hook_not_a_per_method_check(self):
        """Redirect safety must stay central.

        Every management method passes ``allow_redirects=False`` and the session
        response hook raises before any method body inspects a 3xx. That is what
        makes a newly added endpoint safe by default, so pin the hook's presence:
        if it is ever dropped in favor of per-method checks, new endpoints start
        shipping without redirect protection.
        """
        client = gateway.OrchestratorClient(host="127.0.0.1", port=29871, token="t")
        self.assertIn(gateway._refuse_gateway_redirect, client._session.hooks["response"])

        response = gateway.requests.Response()
        response.status_code = 302
        with self.assertRaises(gateway.requests.HTTPError):
            gateway._refuse_gateway_redirect(response)

        response.status_code = 200
        self.assertIs(gateway._refuse_gateway_redirect(response), response)

    def test_management_methods_refuse_cross_origin_redirect_without_replaying_tokens(self):
        origin_requests: list[dict[str, str | None]] = []
        target_requests: list[dict[str, str | None]] = []

        class TargetHandler(BaseHTTPRequestHandler):
            def _record(self) -> None:
                target_requests.append(
                    {
                        "method": self.command,
                        "path": self.path,
                        "authorization": self.headers.get("Authorization"),
                        "x_dc_auth": self.headers.get("X-DC-Auth"),
                    }
                )
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b"{}")

            def do_GET(self) -> None:
                self._record()

            def do_POST(self) -> None:
                self._record()

            def log_message(self, format: str, *args: object) -> None:
                pass

        target_server = ThreadingHTTPServer(("127.0.0.1", 0), TargetHandler)
        target_thread = threading.Thread(target=target_server.serve_forever, daemon=True)
        target_thread.start()
        redirect_url = f"http://127.0.0.1:{target_server.server_port}/redirect-target"

        class OriginHandler(BaseHTTPRequestHandler):
            def _redirect(self) -> None:
                origin_requests.append(
                    {
                        "method": self.command,
                        "path": self.path,
                        "authorization": self.headers.get("Authorization"),
                        "x_dc_auth": self.headers.get("X-DC-Auth"),
                    }
                )
                self.send_response(302)
                self.send_header("Location", redirect_url)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b"{}")

            def do_GET(self) -> None:
                self._redirect()

            def do_POST(self) -> None:
                self._redirect()

            def log_message(self, format: str, *args: object) -> None:
                pass

        origin_server = ThreadingHTTPServer(("127.0.0.1", 0), OriginHandler)
        origin_thread = threading.Thread(target=origin_server.serve_forever, daemon=True)
        origin_thread.start()

        try:
            client = gateway.OrchestratorClient(
                host="127.0.0.1",
                port=origin_server.server_port,
                token="gateway-secret",
            )
            # The local origin server stands in for a proven same-account
            # gateway; this case tests refusal of its redirect target.
            with (
                patch.object(gateway, "_unproven_per_user_gateway_target", return_value=""),
                patch.object(gateway, "_verify_connected_gateway_socket", return_value=None),
            ):
                with self.assertRaises(gateway.requests.HTTPError):
                    client.status()
                with self.assertRaises(gateway.requests.HTTPError):
                    client.health()
                with self.assertRaises(gateway.requests.HTTPError):
                    client.reload_provider_registry()
                self.assertFalse(client.is_running())
        finally:
            origin_server.shutdown()
            origin_server.server_close()
            origin_thread.join(timeout=2)
            target_server.shutdown()
            target_server.server_close()
            target_thread.join(timeout=2)

        self.assertEqual(
            origin_requests,
            [
                {
                    "method": "GET",
                    "path": "/status",
                    "authorization": "Bearer gateway-secret",
                    "x_dc_auth": "Bearer gateway-secret",
                },
                {
                    "method": "GET",
                    "path": "/health",
                    "authorization": "Bearer gateway-secret",
                    "x_dc_auth": "Bearer gateway-secret",
                },
                {
                    "method": "POST",
                    "path": "/v1/config/providers/reload",
                    "authorization": "Bearer gateway-secret",
                    "x_dc_auth": "Bearer gateway-secret",
                },
                {
                    "method": "GET",
                    "path": "/health",
                    "authorization": "Bearer gateway-secret",
                    "x_dc_auth": "Bearer gateway-secret",
                },
            ],
        )
        self.assertEqual(target_requests, [])

    def _client_with_capturing_session(self):
        """Build an OrchestratorClient whose Session captures every
        outbound request. Returns ``(client, requests)`` where
        ``requests`` is a list of ``SimpleNamespace`` capturing
        method, url, headers, json body, and form-data body for each
        call.
        """
        from types import SimpleNamespace
        from unittest.mock import MagicMock

        captured: list = []

        def fake_request(method, url, **kwargs):
            captured.append(
                SimpleNamespace(
                    method=method,
                    url=url,
                    headers={**kwargs.get("headers", {})},
                    json=kwargs.get("json"),
                    data=kwargs.get("data"),
                    params=kwargs.get("params"),
                )
            )
            resp = MagicMock()
            resp.status_code = 200
            resp.json = MagicMock(return_value={"valid": True, "ok": True})
            resp.raise_for_status = MagicMock()
            return resp

        client = gateway.OrchestratorClient(token="t")
        client._session.get = lambda url, **kw: fake_request("GET", url, **kw)
        client._session.post = lambda url, **kw: fake_request("POST", url, **kw)
        return client, captured

    def test_profile_explain_requests_fresh_groups_only_when_asked(self):
        client, captured = self._client_with_capturing_session()
        client.guardrail_profile_resolve(user="alice")
        client.guardrail_profile_resolve(user="alice", fresh_groups=True)
        self.assertEqual(captured[0].params, {"user": "alice"})
        self.assertEqual(captured[1].params, {"user": "alice", "fresh_groups": "1"})

    def test_validate_uses_json_envelope_with_yaml_field(self):
        # The wire format MUST be JSON ({"yaml": "..."}) so the
        # request passes the sidecar's CSRF gate (Content-Type:
        # application/json). Any change to a raw-yaml body is a
        # production regression -- pin both the field name and the
        # Content-Type via requests' json= keyword (which forces
        # application/json automatically).
        client, captured = self._client_with_capturing_session()
        client.ai_usage_validate_confidence_policy("version: 1\n")

        self.assertEqual(len(captured), 1)
        req = captured[0]
        self.assertEqual(req.method, "POST")
        self.assertTrue(req.url.endswith("/api/v1/ai-usage/confidence/policy/validate"))
        self.assertEqual(req.json, {"yaml": "version: 1\n"})
        # The pre-fix bug was data=yaml + Content-Type=application/x-yaml.
        # If either ever shows up here again, the validate endpoint
        # will 415 in production.
        self.assertIsNone(req.data, "must not pass raw body via data=")
        # requests.Session.post(json=...) sets Content-Type to
        # application/json automatically; we don't pass headers ourselves.
        self.assertNotIn("Content-Type", req.headers)

    def test_cli_observability_uses_canonical_json_ingress_and_requires_204(self):
        from types import SimpleNamespace
        from unittest.mock import MagicMock

        client, captured = self._client_with_capturing_session()
        response = MagicMock()
        response.status_code = 204
        response.raise_for_status = MagicMock()

        def post(url, **kwargs):
            captured.append(
                SimpleNamespace(
                    method="POST",
                    url=url,
                    headers={**kwargs.get("headers", {})},
                    json=kwargs.get("json"),
                    data=kwargs.get("data"),
                    params=kwargs.get("params"),
                    allow_redirects=kwargs.get("allow_redirects"),
                )
            )
            return response

        client._session.post = post
        payload = {
            "kind": "action",
            "run_id": "run-1",
            "action": {"name": "policy-reload", "target": "default", "details": "raw"},
        }
        client.emit_cli_observability(payload)
        self.assertEqual(len(captured), 1)
        self.assertTrue(captured[0].url.endswith("/api/v1/observability/cli"))
        self.assertEqual(captured[0].json, payload)
        self.assertEqual(captured[0].method, "POST")
        self.assertFalse(captured[0].allow_redirects)

        response.status_code = 200
        with self.assertRaisesRegex(Exception, "admission was not acknowledged"):
            client.emit_cli_observability(payload)

    def test_locations_url_encodes_ecosystem_and_name(self):
        client, captured = self._client_with_capturing_session()
        client.ai_usage_component_locations("npm", "@org/foo bar")

        self.assertEqual(len(captured), 1)
        url = captured[0].url
        # Spaces, @, /, all must be percent-encoded so the gateway
        # mux can split on slashes correctly. parseComponentPath
        # rejects three-segment paths like "@org/foo/bar/locations"
        # so without encoding this call would 400 in production.
        self.assertIn("%40org%2Ffoo%20bar", url)
        self.assertTrue(url.endswith("/locations"))
        self.assertIn("/api/v1/ai-usage/components/npm/", url)

    def test_history_url_encodes_ecosystem_and_name(self):
        client, captured = self._client_with_capturing_session()
        client.ai_usage_component_history("py%pi", "open?ai")

        url = captured[0].url
        self.assertIn("py%25pi", url)  # % → %25
        self.assertIn("open%3Fai", url)  # ? → %3F
        self.assertTrue(url.endswith("/history"))

    def test_validate_413_is_normalized_to_failure_payload(self):
        # The 413 path bypasses raise_for_status and returns a
        # synthetic {"valid": false, ...} so callers don't need a
        # special-case branch for over-cap files.
        from unittest.mock import MagicMock

        client = gateway.OrchestratorClient(token="t")
        resp = MagicMock()
        resp.status_code = 413
        resp.raise_for_status = MagicMock()
        client._session.post = lambda *a, **kw: resp

        out = client.ai_usage_validate_confidence_policy("x" * 100)
        self.assertEqual(out, {"valid": False, "error": "policy file exceeds size limit"})

    def test_set_alert_disposition_scales_timeout_for_bulk_ids(self) -> None:
        from unittest.mock import MagicMock

        client = gateway.OrchestratorClient(timeout=10, token="t")
        captured: dict[str, object] = {}
        resp = MagicMock()
        resp.status_code = 200
        resp.json.return_value = {"matched": 1}

        def _post(*_args: object, **kwargs: object) -> MagicMock:
            captured["timeout"] = kwargs["timeout"]
            return resp

        client._session.post = _post
        client.set_alert_disposition(
            operation_id="alert-review-test",
            audit_db_identity="sha256:v1:" + "a" * 64,
            disposition="dismissed",
            selector={"ids": [f"alert-{index}" for index in range(325)]},
            preview=True,
        )
        self.assertGreaterEqual(int(captured["timeout"]), 300)


if __name__ == "__main__":
    unittest.main()
