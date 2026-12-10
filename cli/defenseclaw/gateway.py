# Copyright 2026 Cisco Systems, Inc. and its affiliates
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
#
# SPDX-License-Identifier: Apache-2.0

"""Gateway-related helpers shared by every Click command.

This module hosts two cohesive but independent responsibilities:

* :class:`OrchestratorClient` — the HTTP client the Python CLI uses to
  talk to the running sidecar at ``http://{host}:{api_port}``.  Mirrors
  the endpoints exposed in ``internal/gateway/api.go``.
* :func:`resolve_gateway_binary` — the single source of truth for where
  the Python CLI looks for the ``defenseclaw-gateway`` executable on
  disk.  See the helper's own docstring for the resolution order and
  the UX bug that prompted it.
"""

from __future__ import annotations

import json
import os
import posixpath
import shutil
import socket
import stat
import subprocess
import sys
from collections.abc import Iterable, Iterator, Mapping, Sequence
from functools import lru_cache
from typing import Any
from urllib.parse import quote, urlsplit

import requests
from urllib3.connection import HTTPConnection
from urllib3.connectionpool import HTTPConnectionPool

from defenseclaw.gateway_path import (  # noqa: F401  (re-exported: callers and tests reach them here)
    _CANONICAL_INSTALL_DIR,
    GATEWAY_BIN_NAME,
    _installer_venv_gateway,
    _is_runnable_file,
    _launcher_sibling_gateway,
    canonical_install_path,
    path_gateway,
)

PLUGIN_MUTATION_TIMEOUT = 90
ALERT_DISPOSITION_MIN_TIMEOUT_SECONDS = 30
ALERT_DISPOSITION_MAX_TIMEOUT_SECONDS = 300
ALERT_DISPOSITION_SECONDS_PER_TARGET = 1


def alert_disposition_timeout_seconds(target_count: int) -> int:
    """Return a read timeout that can finish sequential alert-review writes.

    Apply walks each matched alert through a protected-state CAS transaction
    on the audit database. A short client timeout expires before a few hundred
    writes on a large local store finish, and the CLI then reports a generic
    confirmation failure even though the gateway may still be applying.
    """
    count = max(int(target_count), 0)
    return min(
        ALERT_DISPOSITION_MAX_TIMEOUT_SECONDS,
        max(
            ALERT_DISPOSITION_MIN_TIMEOUT_SECONDS,
            ALERT_DISPOSITION_MIN_TIMEOUT_SECONDS + count * ALERT_DISPOSITION_SECONDS_PER_TARGET,
        ),
    )


def current_user_guardrail_profile(cfg: Any, *, connector: str = "", timeout: float = 3) -> dict[str, Any] | None:
    """Ask the gateway which guardrail profile applies to the account running this.

    The gateway resolves the account through the OS the way it does for live
    requests (``guardrail profile explain``). ``None`` when no profiles are
    configured; when the gateway cannot answer, the result has ``error``.
    ``overrides`` lists the connectors and agents for which an assignment
    picks another profile for this account (GAP-0075).
    """
    if not getattr(getattr(cfg, "guardrail", None), "profiles", None):
        return None
    from defenseclaw.commands.cmd_status import _enterprise_profile

    user, label = current_profile_account(secure_client=_enterprise_profile(cfg) == "secure_client")
    if not user:
        return {"user": "", "error": "the account name is unknown"}
    try:
        client = OrchestratorClient(
            host=gateway_api_client_host(cfg),
            port=cfg.gateway.api_port,
            token=cfg.gateway.resolved_token(),
            timeout=timeout,
        )
        try:
            result = client.guardrail_profile_resolve(user=user, connector=connector)
            unchecked: list[bool] = []
            overrides = (
                _scoped_profile_overrides(cfg, client, user, str(result.get("profile") or ""), unchecked)
                if not connector
                else []
            )
        finally:
            client.close()
    except requests.exceptions.ReadTimeout as exc:
        # The gateway took the connection and was still resolving the user.
        return {"user": label, "error": str(exc), "timed_out": True}
    except Exception as exc:  # noqa: BLE001 - any transport or HTTP failure.
        return {"user": label, "error": str(exc)}
    answer = {**result, "user": label, "overrides": overrides}
    if unchecked:
        # Agent assignments whose owner could not be confirmed (GAP-1054);
        # no agent ID is named until its owner is known.
        answer["agent_assignments_unchecked"] = True
    return answer


def policy_reload_rejection(policy: dict) -> str:
    """``policy.last_reload_error`` when the gateway rejected a reload, or "".

    A generation built without its Rego modules (``policy.opa_unavailable``)
    was applied, with config.yaml deciding admission and levels; the gateway
    reports it as ``last_reload_error`` "opa: ..." too, but no change was
    rejected (GAP-1033).
    """
    error = str(policy.get("last_reload_error") or "").strip()
    fallback = str(policy.get("opa_unavailable") or "").strip()
    return "" if fallback and error == f"opa: {fallback}" else error


def applied_config_generation(policy: dict) -> int:
    """The config generation the gateway built its policy from, 0 when unknown.

    ``policy.config_generation`` is the writer counter of config.generation.json,
    the number ``config set`` prints, and it survives a gateway restart.
    ``policy.generation`` only counts the rebuilds of the running gateway and
    starts again at 1 when it restarts, so status, doctor and the TUI name the
    config generation (GAP-0642).
    """
    try:
        return max(int(policy.get("config_generation") or 0), 0)
    except (TypeError, ValueError):
        return 0


def gateway_reload_notice(cfg: Any, *, timeout: float = 3) -> str:
    """Say when the running gateway has not applied config.yaml as written, or "".

    ``config validate``, ``guardrail status`` and ``guardrail profile explain``
    describe the file, but the gateway may still run an earlier generation: it
    rejected the last reload (``policy.last_reload_error``), some changed keys
    apply only after a restart (``policy.pending_restart``), or a moved
    ``gateway.api_port`` left it on its previous port until it restarts
    (GAP-0352, GAP-0363). "" when it applied the file or cannot be asked.
    """
    try:
        return _gateway_reload_notice(cfg, timeout)
    except Exception:  # noqa: BLE001 - a notice never fails the command.
        return ""


def _gateway_reload_notice(cfg: Any, timeout: float) -> str:
    gateway = getattr(cfg, "gateway", None)
    port = getattr(gateway, "api_port", 0)
    if gateway is None or not port:
        return ""
    host = gateway_api_client_host(cfg)
    # /health takes no token, so check the holder first: another account's
    # gateway must not answer for this one.
    foreign = foreign_loopback_listener(host, int(port))
    if foreign:
        return f"The gateway this config.yaml names is not this account's: {foreign}."
    client = OrchestratorClient(host=host, port=port, timeout=timeout)
    try:
        health = client.health()
    except requests.exceptions.ConnectionError:
        return _gateway_off_configured_port_notice(host, int(port))
    finally:
        client.close()
    policy = health.get("policy") if isinstance(health, dict) else None
    if not isinstance(policy, dict):
        return ""
    error = policy_reload_rejection(policy)
    if error:
        generation = applied_config_generation(policy)
        enforced = f"config generation {generation}" if generation else "the previous policy"
        return (
            f"The running gateway has NOT applied this config.yaml: it rejected the last reload ({error}) "
            f"and still enforces {enforced}. Fix the file; the gateway reloads it "
            "when it is saved."
        )
    pending = [str(key) for key in policy.get("pending_restart") or [] if str(key).strip()]
    if pending:
        return (
            f"The running gateway applied this config.yaml except {', '.join(pending)}, which takes effect "
            "after `defenseclaw-gateway restart`."
        )
    return ""


def current_gateway_reload_notice() -> str:
    """gateway_reload_notice for the config.yaml in use, or "" when it does not load."""
    try:
        from defenseclaw import config as config_module

        return gateway_reload_notice(config_module.load())
    except Exception:  # noqa: BLE001 - a file that does not load has no gateway to ask about.
        return ""


def _gateway_off_configured_port_notice(host: str, port: int) -> str:
    """This account's gateway is running but not on the configured port, or ""."""
    from defenseclaw.config import default_data_path
    from defenseclaw.doctor_gateway import read_pid_record
    from defenseclaw.process_liveness import pid_alive

    record = read_pid_record(os.path.join(str(default_data_path()), "gateway.pid"))
    if record.status != "ok" or record.pid <= 0 or not pid_alive(record.pid):
        return ""
    return (
        f"This account's gateway (PID {record.pid}) is running but does not answer on "
        f"{_url_host(host)}:{port}, the port config.yaml names: a gateway.api_port change takes effect "
        "after `defenseclaw-gateway restart`, and until then it enforces the configuration it last applied."
    )


def current_profile_account(*, secure_client: bool = False) -> tuple[str, str]:
    """The account the gateway resolves for "you", and the name to show for it.

    On Unix the effective UID identifies the process account; LOGNAME and USER
    can name another account. On Windows the process token SID is authoritative
    because an Entra ID login name may not be resolvable by Windows.
    """
    if os.name != "nt" and not secure_client:
        import pwd

        uid = os.geteuid()
        try:
            label = pwd.getpwuid(uid).pw_name
        except (KeyError, OSError):
            label = str(uid)
        return str(uid), label

    import getpass

    try:
        label = getpass.getuser()
    except Exception:  # noqa: BLE001 - no login name means no answer, not a crash.
        label = ""
    if os.name == "nt":
        from defenseclaw.file_permissions import _windows_current_user_sid

        try:
            return _windows_current_user_sid(), label
        except OSError:
            pass
    return label, label


def _scoped_profile_overrides(
    cfg: Any,
    client: Any,
    user: str,
    profile: str,
    unchecked: list[bool] | None = None,
) -> list[dict[str, str]]:
    """Connector/agent subjects whose resolved profile differs from *profile*.

    An assignment matching ``connectors`` or ``agents`` decides only for that
    connector or agent, so the user-level answer alone would claim *profile*
    decides everywhere. Each candidate is resolved by the gateway, which
    applies the assignment order; an agent is attributed to its connector
    through the user's agent identities, and agents of other users are skipped.
    An agent runs under one connector only, so an assignment that lists
    connectors names it only under its own (GAP-1270). When the user's agents
    cannot be listed, no agent is attributed or named; *unchecked* gets one
    entry so the caller can say agent assignments were not checked (GAP-1054).
    """
    from defenseclaw.connector_paths import KNOWN_CONNECTORS, normalize

    assignments = getattr(cfg.guardrail, "profile_assignments", None) or []
    scoped = [a for a in assignments if a.match.connectors or a.match.agents]
    if not scoped:
        return []
    owners: dict[str, str] | None = None
    if any(a.match.agents for a in scoped):
        try:
            rows = client.agent_identities_all(user=user).get("identities") or []
            owners = {str(r.get("agent_id")): normalize(str(r.get("connector") or "")) for r in rows}
        except Exception:  # noqa: BLE001 - unknown owners: probe without a connector.
            owners = None
    probes: list[tuple[str, str]] = []
    for assignment in scoped:
        configured = getattr(cfg.guardrail, "connectors", {}) or {}
        connectors = [
            normalized
            for name in assignment.match.connectors
            if (normalized := normalize(name)) in KNOWN_CONNECTORS or normalized in configured
        ]
        if assignment.match.connectors and not connectors:
            continue
        for agent in assignment.match.agents or [""]:
            if not agent:
                candidates = connectors or [""]
            elif owners is None:
                if unchecked is not None and not unchecked:
                    unchecked.append(True)
                continue
            elif agent not in owners or (connectors and owners[agent] not in connectors):
                continue
            else:
                candidates = [owners[agent]]
            for connector in candidates:
                if (connector, agent) not in probes:
                    probes.append((connector, agent))
    overrides: list[dict[str, str]] = []
    for connector, agent in probes:
        try:
            answer = client.guardrail_profile_resolve(user=user, connector=connector, agent=agent)
        except Exception:  # noqa: BLE001 - the user-level answer still stands.
            break
        name = str(answer.get("profile") or "")
        if name and name != profile:
            match = str(answer.get("match") or "")
            effective = answer.get("effective")
            mode = str(effective.get("mode") or "") if isinstance(effective, dict) else ""
            overrides.append({"connector": connector, "agent": agent, "profile": name, "match": match, "mode": mode})
    return overrides


def gateway_api_client_host(cfg: Any) -> str:
    """Return a connectable host for the configured sidecar API bind."""
    from defenseclaw.config import api_bind_host

    bind = api_bind_host(cfg)
    if bind in {"::", "[::]"}:
        # An unspecified IPv6 bind is reachable on the IPv6 loopback, which is
        # the exact target. But a host can have IPv6 disabled at the kernel or
        # image level while still running this gateway (hardened base images
        # and some container runtimes do), and on those hosts a ``::`` listener
        # is reached through the IPv4 loopback. Only claim ``::1`` when this
        # process can actually open an IPv6 socket; otherwise fall back to the
        # historical 127.0.0.1 rather than emitting an unconnectable host.
        return "::1" if _ipv6_loopback_available() else "127.0.0.1"
    if bind in {"", "0.0.0.0", "*"}:
        return "127.0.0.1"
    return bind


@lru_cache(maxsize=1)
def _ipv6_loopback_available() -> bool:
    """Return whether this process can bind the IPv6 loopback.

    Cached: the answer is a property of the running kernel and cannot change
    within one CLI invocation. Binding port 0 is a purely local operation --
    it sends no traffic and needs no privileges.
    """
    if not getattr(socket, "has_ipv6", False):
        return False
    try:
        with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as probe:
            probe.bind(("::1", 0))
    except OSError:
        return False
    return True


def _url_host(host: str) -> str:
    """Bracket a bare IPv6 literal for use in an HTTP authority."""
    if ":" in host and not host.startswith("["):
        return f"[{host}]"
    return host


def _refuse_gateway_redirect(response: requests.Response, **_kwargs: Any) -> requests.Response:
    """Reject every management-channel redirect before callers parse a body."""
    if 300 <= response.status_code < 400:
        raise requests.HTTPError(
            f"gateway response redirect refused ({response.status_code})",
            response=response,
        )
    return response


# ---------------------------------------------------------------------------
# Sandbox API (/api/v1/sandbox/...)
# ---------------------------------------------------------------------------
#
# Mirrors the typed Go client in internal/sandbox/sandboxapi. Every non-2xx
# answer carries {"code", "error", "detail", "violation"}; the codes are stable
# machine tokens and "error" is the sentence to show a person.

SANDBOX_API_PREFIX = "/api/v1/sandbox"
SANDBOX_ADMIN_MESSAGE = "blocked by your organization's DefenseClaw policy"
# Lifecycle calls can wait for OpenShell (start, stop, undo, review, delete).
SANDBOX_LIFECYCLE_TIMEOUT = 180
# Activity streams carry a keepalive every 15 seconds.
SANDBOX_STREAM_READ_TIMEOUT = 45

_SANDBOX_STATUS_CODES = {
    400: "invalid_request",
    401: "policy_violation",
    403: "policy_violation",
    404: "not_found",
    409: "conflict",
    502: "upstream_error",
    503: "unavailable",
}


class SandboxAPIError(Exception):
    """A refused or failed sandbox API call, with a message fit for people."""

    def __init__(
        self,
        code: str,
        message: str,
        *,
        detail: str = "",
        status: int = 0,
        violation: Mapping[str, Any] | None = None,
    ) -> None:
        super().__init__(message if not detail else f"{message}: {detail}")
        self.code = code
        self.message = message
        self.detail = detail
        self.status = status
        self.violation = dict(violation) if isinstance(violation, Mapping) else None

    @property
    def admin(self) -> bool:
        """Whether a sandbox.admin constraint refused the request."""
        return self.code == "admin_violation" or bool(self.violation and self.violation.get("admin"))

    @property
    def unavailable(self) -> bool:
        return self.code in {"unavailable", "disabled"}

    def plain(self) -> str:
        """One line for a status bar or toast; never a stack trace."""
        if self.admin and SANDBOX_ADMIN_MESSAGE not in self.message:
            return f"{SANDBOX_ADMIN_MESSAGE}: {self.message}"
        return self.message


def _sandbox_error(resp: requests.Response) -> SandboxAPIError:
    body: Any = None
    try:
        body = resp.json()
    except ValueError:
        body = None
    code = ""
    message = ""
    detail = ""
    violation = None
    if isinstance(body, Mapping):
        code = str(body.get("code") or "")
        message = str(body.get("error") or "")
        detail = str(body.get("detail") or "")
        raw_violation = body.get("violation")
        violation = raw_violation if isinstance(raw_violation, Mapping) else None
    if not message:
        text = (resp.text or "").strip()
        message = text[:300] if text and not text.startswith("{") else (resp.reason or f"HTTP {resp.status_code}")
    if not code:
        code = _SANDBOX_STATUS_CODES.get(resp.status_code, "internal")
    return SandboxAPIError(code, message, detail=detail, status=resp.status_code, violation=violation)


def parse_sse_events(lines: Iterable[str | bytes]) -> Iterator[dict[str, Any]]:
    """Decode a text/event-stream of sandbox activity events.

    Mirrors ``sandboxapi.ReadEvents``: ``data:`` lines accumulate until a blank
    line dispatches them and comment lines (the keepalive) are skipped. A
    malformed event is skipped rather than ending the stream.
    """
    data: list[str] = []

    def dispatch() -> dict[str, Any] | None:
        if not data:
            return None
        raw = "\n".join(data)
        data.clear()
        try:
            event = json.loads(raw)
        except ValueError:
            return None
        return event if isinstance(event, dict) else None

    for line in lines:
        if isinstance(line, bytes):
            line = line.decode("utf-8", errors="replace")
        line = line.rstrip("\r\n")
        if line == "":
            event = dispatch()
            if event is not None:
                yield event
            continue
        if line.startswith(":"):
            continue
        if line.startswith("data:"):
            value = line[len("data:") :]
            data.append(value[1:] if value.startswith(" ") else value)
    event = dispatch()
    if event is not None:
        yield event


class SandboxActivityStream:
    """An open ``GET /api/v1/sandbox/activity?follow=true`` stream.

    Iterate for events; :meth:`close` (from any thread) ends the iteration.
    """

    def __init__(self, response: requests.Response) -> None:
        self._response = response
        self._closed = False

    def __iter__(self) -> Iterator[dict[str, Any]]:
        try:
            yield from parse_sse_events(self._response.iter_lines(decode_unicode=False))
        except (requests.RequestException, AttributeError, ValueError, OSError) as exc:
            if self._closed:
                return
            raise SandboxAPIError(
                "unavailable", "the activity stream from the DefenseClaw daemon broke off", detail=str(exc)
            ) from exc
        finally:
            self.close()

    @property
    def closed(self) -> bool:
        return self._closed

    def close(self) -> None:
        self._closed = True
        try:
            self._response.close()
        except Exception:  # noqa: BLE001 - closing a dead socket is best effort
            pass


class GatewayListenerNotOwnedError(requests.ConnectionError):
    """The local API listener was not proven to be this account's gateway."""


class GatewayNotRunningError(GatewayListenerNotOwnedError):
    """The verified gateway PID is absent, so no request bytes were sent."""


def foreign_loopback_listener(host: str, port: int) -> str:
    """Explain a loopback API listener that belongs to another account, or "".

    GAP-1260: the per-user CLI sent this account's gateway token to whatever
    listened on the configured port, so an account that held it (or the old
    port after a move) collected the token. Like ``defenseclaw-gateway
    start``, this names the holder from the kernel's socket tables on Linux,
    or from ``lsof`` on macOS, which lists only this account's sockets. On
    Windows (GAP-1343) the holder is another account's when it is not the
    recorded gateway and this account may not open it. It returns ""
    whenever ownership is unknown, for a non-loopback host, and on a managed
    host, where the gateway is a service of another account by design.
    """
    import ipaddress

    if not 0 < int(port) <= 65535:
        return ""
    try:
        if not ipaddress.ip_address(str(host).strip("[]")).is_loopback:
            return ""
    except ValueError:
        if str(host).strip().lower() != "localhost":
            return ""
    from defenseclaw.upgrade_shim import _windows_managed_profile, managed_descriptor

    if managed_descriptor() or (os.name == "nt" and _windows_managed_profile()):
        return ""
    if os.name == "nt":
        problem = _windows_foreign_listener(str(host), int(port))
    else:
        problem = _foreign_loopback_listener_uncached(int(port), host=str(host))
    if problem:
        if root_reason := _root_gateway_listener_reason(int(port)):
            return root_reason
        problem = (
            f"{_url_host(str(host))}:{port} is held by {problem}, not by this account's gateway, "
            "so the gateway token was not sent. Run `defenseclaw-gateway start` to see how to "
            "move this account's gateway to a free port"
        )
    return problem


def _root_gateway_listener_reason(port: int) -> str:
    """Return the root-listener diagnosis without authorizing a token send."""
    try:
        from defenseclaw import config
        from defenseclaw.commands.cmd_doctor import _trusted_gateway_listener

        cfg = config.load(without_guardrail_profiles=True)
        trust = _trusted_gateway_listener(cfg, api_port=int(port))
    except Exception:  # noqa: BLE001 - unknown ownership stays untrusted
        return ""
    return trust.detail if trust.code == "root_gateway" else ""


def _unproven_per_user_gateway_target(host: str, port: int) -> str:
    """Return why a token-bearing CLI target is not proven to be this gateway."""
    if _managed_connected_verifier_spec() is not None:
        return ""
    try:
        from defenseclaw import config
        from defenseclaw.commands.cmd_doctor import _trusted_gateway_listener

        cfg = config.load(without_guardrail_profiles=True)
        configured = gateway_api_client_host(cfg)
        if host != configured or int(port) != int(cfg.gateway.api_port):
            # A saved listener edit applies at the next restart; until then the
            # running gateway's own descriptor names its endpoint (GAP-0441).
            from defenseclaw.logger import _running_gateway_address

            if _running_gateway_address(str(getattr(cfg, "data_dir", "") or "")) != (host, int(port)):
                return f"{host}:{port} is not the configured gateway endpoint for this account"
        trust = _trusted_gateway_listener(cfg, api_port=int(port))
        if not trust.trusted:
            if getattr(trust, "code", None) == "missing":
                raise GatewayNotRunningError(trust.detail or "the gateway is not running")
            return trust.detail or "gateway listener ownership could not be verified"
    except GatewayNotRunningError:
        raise
    except Exception:  # noqa: BLE001 - unknown ownership fails closed.
        return "gateway listener ownership could not be verified"
    return ""


def _windows_foreign_listener(host: str, port: int) -> str:
    """Name another account's process listening on ``port`` on Windows, or "".

    The owner-PID table lists every account's listeners. The holder is this
    account's when it is the gateway recorded in gateway.pid, or a process
    this account may open; a standard account cannot open another account's
    process, so "denied" means another account holds the port.
    """
    from defenseclaw import doctor_gateway as evidence
    from defenseclaw.config import default_data_path

    host = "" if host.strip("[]").casefold() == "localhost" else host
    listener = evidence._windows_listener_evidence(port, host=host)
    if listener.status != "ok" or listener.pid <= 0:
        return ""
    record = evidence.read_pid_record(os.path.join(str(default_data_path()), "gateway.pid"))
    if record.status == "ok" and record.pid == listener.pid:
        return ""
    if evidence._windows_process_evidence(listener.pid).status != "denied":
        return ""
    return f"PID {listener.pid}, a process of another account"


def _foreign_loopback_listener_uncached(port: int, proc_net: str = "/proc/self/net", *, host: str = "127.0.0.1") -> str:
    import ipaddress

    target_host = host.strip("[]")
    try:
        target = ipaddress.ip_address(target_host)
    except ValueError:
        if target_host.casefold() != "localhost":
            return ""
        target = ipaddress.ip_address("127.0.0.1")
    own_uid = os.getuid()
    if sys.platform.startswith("linux"):
        from defenseclaw.doctor_gateway import _linux_proc_net_endpoint

        owners: set[int] = set()
        for table in (os.path.join(proc_net, "tcp"), os.path.join(proc_net, "tcp6")):
            try:
                with open(table, encoding="ascii") as stream:
                    rows = stream.readlines()[1:]
            except (OSError, UnicodeError):
                continue
            for row in rows:
                fields = row.split()
                # State 0A is LISTEN; field 7 is the socket owner's uid.
                if len(fields) < 8 or fields[3] != "0A" or not fields[7].isdigit():
                    continue
                endpoint = _linux_proc_net_endpoint(fields[1])
                if endpoint is None or endpoint[1] != port:
                    continue
                if endpoint[0].version == target.version and (endpoint[0] == target or endpoint[0].is_unspecified):
                    owners.add(int(fields[7]))
        foreign_owners = owners - {own_uid}
        if not foreign_owners:
            return ""
        if own_uid != 0:
            # Another account's login and uid are not for a colleague to see
            # (GAP-2340); an administrator gets the full description.
            return "a process of another account"
        uid = min(foreign_owners)
        try:
            import pwd

            return f"a process of another account (uid {uid}, {pwd.getpwuid(uid).pw_name})"
        except (ImportError, KeyError):
            return f"a process of another account (uid {uid})"
    if sys.platform == "darwin":
        import subprocess

        from defenseclaw.doctor_gateway import trusted_lsof_path

        lsof = trusted_lsof_path()
        if not lsof:
            return ""
        try:
            proc = subprocess.run(
                [lsof, "-nP", "-a", "-u", str(own_uid), f"-iTCP@{host}:{port}", "-sTCP:LISTEN", "-t"],
                capture_output=True,
                text=True,
                timeout=3,
                check=False,
            )
        except (OSError, subprocess.SubprocessError):
            return ""
        if proc.stdout.strip() or proc.returncode not in (0, 1) or proc.stderr.strip():
            return ""
        # lsof lists only this account's sockets: a listener it does not show
        # that still accepts connections belongs to another account.
        try:
            with socket.create_connection((target_host, port), timeout=1):
                pass
        except OSError:
            return ""
        return "a process of another account"
    return ""


#: How long the gateway's peer check waits for a managed gateway that socket
#: activation is still starting (defaultHookRequestTimeout in
#: internal/gateway/connector/hookexec).
_CONNECTED_VERIFIER_MAX_WAIT = 10.0
#: The wait the check had before it followed the caller's budget.
_CONNECTED_VERIFIER_MIN_WAIT = 3.0
#: The helper's own start and exit.
_CONNECTED_VERIFIER_MARGIN = 1.0


def _connected_verifier_timeout(budget: object) -> float:
    """How long the helper may take to prove a connected socket.

    It used to be killed after 3 s while the gateway's check waits up to
    10 s for a socket-activated gateway to start and accept, so a request
    the release client answered within its 5 s read timeout was refused
    (GAP-1138). The helper now gets the caller's timeout, between 3 and
    10 s, plus its own start-up. The HTTP response keeps its whole read
    timeout: urllib3 sets it on the socket after the request is written.
    """
    try:
        seconds = float(budget)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        seconds = _CONNECTED_VERIFIER_MAX_WAIT
    if not seconds > 0 or seconds == float("inf"):
        seconds = _CONNECTED_VERIFIER_MAX_WAIT
    return min(max(seconds, _CONNECTED_VERIFIER_MIN_WAIT), _CONNECTED_VERIFIER_MAX_WAIT) + _CONNECTED_VERIFIER_MARGIN


def _verify_connected_gateway_socket(sock: socket.socket, host: str, port: int) -> None:
    """Prove the accepted server socket before urllib3 writes request bytes.

    The socket's timeout is still the caller's connect budget, which the
    helper gets (:func:`_connected_verifier_timeout`).
    """
    remote = sock.getpeername()
    local = sock.getsockname()
    if remote[1] != port or (host.strip("[]") != "localhost" and remote[0] != host.strip("[]")):
        raise GatewayListenerNotOwnedError("connected gateway endpoint changed")
    managed = _managed_connected_verifier_spec()
    try:
        if managed:
            binary = _trusted_connected_verifier_binary(managed[0], managed=True)
        else:
            binary = _per_user_connected_verifier()

        def format_addr(endpoint) -> str:
            return f"{_url_host(endpoint[0])}:{endpoint[1]}"

        argv = [binary, "hook-verify-connected", "--local", format_addr(local), "--remote", format_addr(remote)]
        if managed:
            argv.extend(["--managed-service", managed[1]])
        result = subprocess.run(
            argv,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=_connected_verifier_timeout(getattr(sock, "gettimeout", lambda: None)()),
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise GatewayListenerNotOwnedError("connected gateway owner could not be verified") from exc
    if result.returncode != 0:
        raise GatewayListenerNotOwnedError("connected gateway socket belongs to another account or is unverified")


def _managed_connected_verifier_spec() -> tuple[str, str] | None:
    """Select only the fixed package helper and protected service identity."""
    from defenseclaw.upgrade_shim import _windows_managed_profile, managed_descriptor

    if os.name == "nt" and _windows_managed_profile():
        return (packaged_windows_gateway_path() or "", "DefenseClawGateway")
    descriptor = managed_descriptor()
    if descriptor:
        binary = _MANAGED_GATEWAY_BINARIES.get(descriptor, "")
        service = "defenseclaw-gateway.service" if sys.platform.startswith("linux") else "com.cisco.defenseclaw.gateway"
        return binary, service
    if sys.platform == "darwin" and os.path.lexists("/opt/cisco/secureclient/defenseclaw"):
        return "/opt/cisco/secureclient/defenseclaw/bin/defenseclaw-gateway", "com.cisco.secureclient.defenseclaw"
    return None


def _per_user_connected_verifier() -> str:
    """The gateway that proves a per-user socket, from a supported location.

    Only ``~/.local/bin`` was tried, so an install that runs its gateway
    from the native Windows package, ``DEFENSECLAW_GATEWAY_BIN``, ``PATH``
    or the folder of this ``defenseclaw`` launcher refused every request
    (GAP-1138). These are the locations of :func:`resolve_gateway_binary`,
    in its order; a corroborated Windows package uses only its own sibling.
    The first candidate that passes the custody check runs.
    """
    if packaged_windows_install_root():
        candidates = [packaged_windows_gateway_path() or ""]
    else:
        # env, this install's own layout, PATH, canonical: a sibling that
        # fails the custody check still lets a trusted PATH gateway be tried.
        candidates = [
            os.environ.get("DEFENSECLAW_GATEWAY_BIN", "").strip(),
            _launcher_sibling_gateway() or "",
            shutil.which(GATEWAY_BIN_NAME) or "",
            canonical_install_path(),
        ]
    for candidate in dict.fromkeys(candidates):
        if not candidate:
            continue
        try:
            return _trusted_connected_verifier_binary(candidate, managed=False)
        except OSError:
            continue
    raise OSError("gateway verifier binary is unavailable")


def _trusted_connected_verifier_binary(binary: str, *, managed: bool) -> str:
    """Return the path to run, after its custody check.

    The managed package's helper and every folder above it belong to root.
    A per-user helper passes the check of the gateway lifecycle
    (:func:`trusted_posix_executable_path`): held, with every folder above
    it, by root or this account and writable by no other. A symlinked
    helper is refused on every OS.
    """
    if not binary or not os.path.isabs(binary):
        raise OSError("gateway verifier binary is unavailable")
    if not managed:
        info = os.lstat(binary)
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
            raise OSError("gateway helper is not a regular file")
        if os.name != "nt":
            from defenseclaw.file_permissions import trusted_posix_executable_path

            return trusted_posix_executable_path(binary)
        # Windows: no symlinked folder in the last three levels either.
        path = binary
        for _ in range(3):
            path = os.path.dirname(path)
            if stat.S_ISLNK(os.lstat(path).st_mode):
                raise OSError("untrusted gateway helper path")
        return binary
    path = binary
    while True:
        info = os.lstat(path)
        if stat.S_ISLNK(info.st_mode) or (os.name != "nt" and (info.st_uid != 0 or info.st_mode & 0o022)):
            raise OSError("untrusted gateway helper path")
        if path == binary and not stat.S_ISREG(info.st_mode):
            raise OSError("gateway helper is not a regular file")
        if path == binary and os.name != "nt" and not os.access(binary, os.X_OK):
            raise OSError("gateway helper is not executable")
        parent = os.path.dirname(path)
        if parent == path:
            break
        path = parent
    return binary


class _GatewayVerifiedConnection(HTTPConnection):
    def connect(self) -> None:
        super().connect()
        try:
            _verify_connected_gateway_socket(self.sock, self.host, self.port)
        except Exception:
            self.close()
            raise


class _GatewayVerifiedPool(HTTPConnectionPool):
    ConnectionCls = _GatewayVerifiedConnection


class _GatewayVerifiedAdapter(requests.adapters.HTTPAdapter):
    def init_poolmanager(self, connections, maxsize, block=False, **pool_kwargs) -> None:
        super().init_poolmanager(connections, maxsize, block=block, **pool_kwargs)
        self.poolmanager.pool_classes_by_scheme = dict(self.poolmanager.pool_classes_by_scheme)
        self.poolmanager.pool_classes_by_scheme["http"] = _GatewayVerifiedPool


class _GatewaySession(requests.Session):
    """A session that sends a bearer token only to this account's listener."""

    def __init__(self, host: str, port: int) -> None:
        super().__init__()
        self._dc_target = (host, port)
        self.mount("http://", _GatewayVerifiedAdapter())

    def send(self, request, **kwargs):  # type: ignore[override]
        target = urlsplit(request.url)
        if (
            target.scheme != "http"
            or target.hostname != self._dc_target[0].strip("[]")
            or target.port != self._dc_target[1]
            or target.username is not None
        ):
            raise GatewayListenerNotOwnedError(
                "request target changed from the verified gateway endpoint", request=request
            )
        problem = _unproven_per_user_gateway_target(*self._dc_target)
        if problem:
            raise GatewayListenerNotOwnedError(problem, request=request)
        return super().send(request, **kwargs)


class RoutingAPIError(Exception):
    """A refusal or error answer from a /api/v1/routing route or GET /usage."""

    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status = status
        self.message = message

    def plain(self) -> str:
        if self.status == 404 and not self.message:
            return "the gateway does not know that (not in its recent decisions, or this build has no routing API)"
        if self.status in (401, 403) and not self.message:
            return "the gateway refused: only an administrator may ask that"
        return self.message or f"the gateway answered HTTP {self.status}"


def claimed_root_key(hint: str) -> str:
    """The gateway's row key for a claimed config root
    (agentidentity.NormalizeInstallFP): "/" separators, cleaned, no trailing
    separator, and case-folded for a Windows drive or UNC path. A row whose
    hint is spelled another way on a later page is still the same row."""
    hint = hint.strip()
    if not hint:
        return ""
    windows = "\\" in hint or (len(hint) >= 2 and hint[1] == ":" and hint[0].isascii() and hint[0].isalpha())
    path = hint.replace("\\", "/")
    unc = path.startswith("//")
    path = posixpath.normpath(path)
    if unc and not path.startswith("//"):
        path = "/" + path
    return _go_lower(path) if windows or unc else path


def _go_lower(text: str) -> str:
    """Go's strings.ToLower: the simple lowercase of each character.
    str.lower() uses full mappings (U+0130 becomes "i" plus U+0307) and a
    word-final sigma, so two roots Go keeps apart would share one key."""
    return "".join("i" if ch == "\u0130" else ch.lower() for ch in text)


class OrchestratorClient:
    def __init__(
        self,
        host: str = "127.0.0.1",
        port: int = 18970,
        timeout: int = 5,
        token: str = "",
        plugin_timeout: int | None = None,
    ) -> None:
        self.base_url = f"http://{_url_host(host)}:{port}"
        self.timeout = timeout
        self.plugin_timeout = max(timeout, plugin_timeout or PLUGIN_MUTATION_TIMEOUT)
        self._session = _GatewaySession(host, port)
        # This client talks to the operator-selected managed gateway, often on
        # loopback or a local standalone bridge address. Environment proxy
        # discovery can forward both gateway bearer headers to HTTP_PROXY and
        # let the proxy impersonate gateway responses. Keep the management
        # channel direct on every platform.
        self._session.trust_env = False
        # Requests dispatches response hooks before it follows redirects or
        # returns the response to a method. Coupled with allow_redirects=False
        # on every call below, this gives every present and future management
        # endpoint one consistent fail-closed redirect policy.
        self._session.hooks["response"].append(_refuse_gateway_redirect)
        self._session.headers["X-DefenseClaw-Client"] = "python-cli"
        if token:
            self._session.headers["Authorization"] = f"Bearer {token}"
            self._session.headers["X-DC-Auth"] = f"Bearer {token}"

    def health(self) -> dict[str, Any]:
        resp = self._session.get(
            f"{self.base_url}/health",
            timeout=self.timeout,
            allow_redirects=False,
        )
        resp.raise_for_status()
        return resp.json()

    def status(self) -> dict[str, Any]:
        # No per-method redirect check: the session-level ``_refuse_gateway_redirect``
        # hook already raises before any method sees a 3xx response, so a local
        # copy here would be unreachable and would imply — wrongly — that
        # redirect safety is something each new endpoint must remember to add.
        resp = self._session.get(
            f"{self.base_url}/status",
            timeout=self.timeout,
            allow_redirects=False,
        )
        resp.raise_for_status()
        return resp.json()

    def provider_registry(self) -> dict[str, Any]:
        resp = self._session.get(
            f"{self.base_url}/v1/config/providers",
            timeout=self.timeout,
            allow_redirects=False,
        )
        resp.raise_for_status()
        data = resp.json()
        if not isinstance(data, dict) or not isinstance(data.get("providers"), list):
            raise ValueError("sidecar returned a malformed provider registry")
        return data

    def reload_provider_registry(self) -> dict[str, Any]:
        resp = self._session.post(
            f"{self.base_url}/v1/config/providers/reload",
            json={},
            timeout=self.timeout,
            allow_redirects=False,
        )
        resp.raise_for_status()
        data = resp.json()
        if not isinstance(data, dict) or data.get("status") != "ok":
            raise ValueError("sidecar returned a malformed provider reload response")
        return data

    def reload_policy(self) -> dict[str, Any]:
        """POST /policy/reload so the gateway recompiles OPA policy from disk.

        Raises ``requests.HTTPError`` when the gateway rejects the reload
        (e.g. the Rego/data.json no longer compiles) and ``ValueError`` on a
        malformed success body. Connection errors propagate unchanged so
        callers can tell "not running" from "rejected".
        """
        resp = self._session.post(
            f"{self.base_url}/policy/reload",
            json={},
            timeout=self.timeout,
            allow_redirects=False,
        )
        resp.raise_for_status()
        data = resp.json()
        if not isinstance(data, dict) or data.get("status") != "reloaded":
            raise ValueError("gateway returned a malformed policy reload response")
        return data

    def acp_profiles(self) -> dict[str, Any]:
        """GET /v1/acp/profiles: the ACP policy the running gateway has loaded."""
        resp = self._session.get(
            f"{self.base_url}/v1/acp/profiles",
            timeout=self.timeout,
            allow_redirects=False,
        )
        resp.raise_for_status()
        data = resp.json()
        if not isinstance(data, dict):
            raise ValueError("gateway returned a malformed ACP profiles response")
        return data

    def secret_flow(self, *, session: str = "") -> dict[str, Any]:
        """GET /v1/guardrail/secret-flow: the live Secret flow tracking view.

        With ``session`` it returns that session's redacted explain payload
        (label, counts, recent hits); without it the config summary and the
        number of tracked sessions. Paths and secret values are never
        returned.
        """
        params = {"session": session} if session else {}
        resp = self._session.get(
            f"{self.base_url}/v1/guardrail/secret-flow",
            params=params,
            timeout=self.timeout,
            allow_redirects=False,
        )
        resp.raise_for_status()
        data = resp.json()
        if not isinstance(data, dict):
            raise ValueError("gateway returned a malformed secret-flow view")
        return data

    def guardrail_profile_resolve(
        self, *, user: str = "", connector: str = "", agent: str = "", fresh_groups: bool = False
    ) -> dict[str, Any]:
        """GET /api/v1/guardrail/profiles/resolve: the profile a subject would get."""
        params = {key: value for key, value in (("user", user), ("connector", connector), ("agent", agent)) if value}
        if fresh_groups:
            params["fresh_groups"] = "1"
        resp = self._session.get(
            f"{self.base_url}/api/v1/guardrail/profiles/resolve",
            params=params,
            timeout=self.timeout,
            allow_redirects=False,
        )
        resp.raise_for_status()
        data = resp.json()
        if not isinstance(data, dict):
            raise ValueError("gateway returned a malformed profile resolution")
        return data

    def emit_cli_observability(self, payload: Mapping[str, Any]) -> None:
        """Hand one raw Python-CLI fact to the canonical v8 runtime.

        Destination selection, redaction, SQLite persistence, and fanout all
        happen in the gateway. A non-204 response means admission was not
        confirmed and is intentionally surfaced to the caller.
        """
        resp = self._session.post(
            f"{self.base_url}/api/v1/observability/cli",
            json=dict(payload),
            timeout=self.timeout,
            allow_redirects=False,
        )
        resp.raise_for_status()
        if resp.status_code != 204:
            raise requests.HTTPError("canonical observability admission was not acknowledged")

    def set_alert_disposition(
        self,
        *,
        operation_id: str,
        audit_db_identity: str,
        disposition: str,
        selector: Mapping[str, Any],
        preview: bool,
        selection_digest: str | None = None,
        timeout: int | None = None,
    ) -> dict[str, Any]:
        """Preview or apply protected alert-review state through the CAS API."""

        payload: dict[str, Any] = {
            "operation_id": operation_id,
            "audit_db_identity": audit_db_identity,
            "disposition": disposition,
            "selector": dict(selector),
            "preview": preview,
        }
        if selection_digest:
            payload["selection_digest"] = selection_digest
        ids = selector.get("ids")
        id_count = len(ids) if isinstance(ids, (list, tuple)) else 0
        request_timeout = max(self.timeout, alert_disposition_timeout_seconds(id_count))
        if timeout is not None:
            request_timeout = max(request_timeout, int(timeout))
        resp = self._session.post(
            f"{self.base_url}/api/v1/alerts/disposition",
            json=payload,
            timeout=request_timeout,
            allow_redirects=False,
        )
        if resp.status_code not in {200, 409, 503}:
            resp.raise_for_status()
        data = resp.json()
        if not isinstance(data, dict):
            raise ValueError("gateway returned a malformed alert disposition response")
        data["_http_status"] = resp.status_code
        return data

    def close(self) -> None:
        self._session.close()

    def routing_request(
        self, method: str, path: str, *, params: Mapping[str, Any] | None = None, json: Any = None
    ) -> Any:
        """One call to a routing or usage route; RoutingAPIError on a non-2xx answer."""
        if not (path.startswith("/api/v1/routing/") or path == "/usage"):
            raise ValueError(f"not a routing route: {path}")
        resp = self._session.request(
            method, f"{self.base_url}{path}", params=params, json=json, timeout=self.timeout, allow_redirects=False
        )
        if resp.status_code >= 400:
            message = ""
            try:
                body = resp.json()
                if isinstance(body, dict):
                    message = str(body.get("error") or body.get("message") or "")
            except ValueError:
                pass
            raise RoutingAPIError(resp.status_code, message[:512])
        return resp.json() if resp.content else {}

    def disable_skill(self, skill_key: str) -> dict[str, Any]:
        resp = self._session.post(
            f"{self.base_url}/skill/disable",
            json={"skillKey": skill_key},
            timeout=self.timeout,
            allow_redirects=False,
        )
        resp.raise_for_status()
        return resp.json()

    def enable_skill(self, skill_key: str) -> dict[str, Any]:
        resp = self._session.post(
            f"{self.base_url}/skill/enable",
            json={"skillKey": skill_key},
            timeout=self.timeout,
            allow_redirects=False,
        )
        resp.raise_for_status()
        return resp.json()

    def list_skills(self) -> dict[str, Any]:
        resp = self._session.get(
            f"{self.base_url}/skills",
            timeout=self.timeout,
            allow_redirects=False,
        )
        resp.raise_for_status()
        return resp.json()

    def disable_plugin(self, plugin_name: str) -> dict[str, Any]:
        resp = self._session.post(
            f"{self.base_url}/plugin/disable",
            json={"pluginName": plugin_name},
            timeout=self.plugin_timeout,
            allow_redirects=False,
        )
        resp.raise_for_status()
        return resp.json()

    def enable_plugin(self, plugin_name: str) -> dict[str, Any]:
        resp = self._session.post(
            f"{self.base_url}/plugin/enable",
            json={"pluginName": plugin_name},
            timeout=self.plugin_timeout,
            allow_redirects=False,
        )
        resp.raise_for_status()
        return resp.json()

    def scan_skill(self, target: str, name: str = "", timeout: float = 120) -> dict[str, Any]:
        """Request a skill scan on the remote sidecar host.

        The sidecar runs the skill-scanner locally against the target path
        on that machine and returns the ScanResult JSON. The gateway bounds
        the scan by scanners.skill_scanner.timeouts.scan_s, so the caller
        passes a timeout a little longer than that.
        """
        resp = self._session.post(
            f"{self.base_url}/v1/skill/scan",
            json={"target": target, "name": name},
            timeout=timeout,
            allow_redirects=False,
        )
        resp.raise_for_status()
        return resp.json()

    def emit_agent_discovery(self, report: dict[str, Any]) -> dict[str, Any]:
        """Emit a sanitized agent-discovery report through the sidecar.

        The caller owns sanitizing local filesystem paths before invoking this
        method. The sidecar endpoint is token-authenticated and fans the report
        into gateway lifecycle telemetry plus OTel metrics/logs.
        """
        resp = self._session.post(
            f"{self.base_url}/api/v1/agents/discovery",
            json=report,
            timeout=self.timeout,
            allow_redirects=False,
        )
        resp.raise_for_status()
        return resp.json()

    def agent_identities(
        self,
        *,
        user: str | None = None,
        connector: str | None = None,
        cursor: str = "",
        limit: int = 0,
    ) -> dict[str, Any]:
        """Fetch one page of agent identities (``GET /api/v1/agents/identities``),
        optionally narrowed to one user or one connector."""
        params = {key: value for key, value in (("user", user), ("connector", connector), ("cursor", cursor)) if value}
        if limit > 0:
            params["limit"] = str(limit)
        resp = self._session.get(
            f"{self.base_url}/api/v1/agents/identities",
            params=params,
            timeout=self.timeout,
            allow_redirects=False,
        )
        resp.raise_for_status()
        return resp.json()

    def agent_identities_all(
        self,
        *,
        user: str | None = None,
        connector: str | None = None,
        limit: int = 0,
        max_pages: int = 64,
    ) -> dict[str, Any]:
        """Fetch every page of agent identities, or the ``limit`` most recently
        seen, into one payload.

        Rows can move up between pages when an agent is seen again, so a row
        already listed is not listed twice. A repeated or missing cursor ends
        the walk, and ``max_pages`` bounds it. ``next_cursor`` stays set when
        rows were left out, and ``total`` says how many there are.
        """
        rows: list[dict[str, Any]] = []
        listed: set[tuple[str, str]] = set()
        seen: set[str] = set()
        cursor = ""
        pages = 0
        while True:
            extra: dict[str, Any] = {"cursor": cursor} if cursor else {}
            if limit > 0:
                extra["limit"] = limit - len(rows)
            payload = self.agent_identities(user=user, connector=connector, **extra)
            pages += 1
            for row in payload.get("identities") or []:
                if not isinstance(row, dict):
                    continue
                agent_id = str(row.get("agent_id") or "")
                row_key = (agent_id, claimed_root_key(str(row.get("install_hint") or "")))
                if agent_id and row_key not in listed:
                    listed.add(row_key)
                    rows.append(row)
            seen.add(cursor)
            cursor = str(payload.get("next_cursor") or "")
            if not cursor or cursor in seen or pages >= max_pages or 0 < limit <= len(rows):
                break
        out = dict(payload)
        out["identities"] = rows
        out["next_cursor"] = "" if cursor in seen else cursor
        return out

    def ai_usage(self) -> dict[str, Any]:
        resp = self._session.get(
            f"{self.base_url}/api/v1/ai-usage",
            timeout=self.timeout,
            allow_redirects=False,
        )
        resp.raise_for_status()
        return resp.json()

    def scan_ai_usage(self) -> dict[str, Any]:
        resp = self._session.post(
            f"{self.base_url}/api/v1/ai-usage/scan",
            json={},
            timeout=120,
            allow_redirects=False,
        )
        resp.raise_for_status()
        return resp.json()

    def ai_runtime(self) -> dict[str, Any]:
        """Fetch the most recent runtime-plane snapshot.

        The response carries coverage -- how much of the process and
        connection table this run could see -- alongside the findings, so a
        caller cannot render one without the other. A quiet host and a blind
        sensor look identical if you only read the findings.
        """
        resp = self._session.get(
            f"{self.base_url}/api/v1/ai-usage/runtime",
            timeout=self.timeout,
            allow_redirects=False,
        )
        resp.raise_for_status()
        return resp.json()

    def scan_ai_runtime(self) -> dict[str, Any]:
        """Trigger one immediate runtime-plane poll and return its result."""
        resp = self._session.post(
            f"{self.base_url}/api/v1/ai-usage/runtime/scan",
            json={},
            timeout=120,
            allow_redirects=False,
        )
        resp.raise_for_status()
        return resp.json()

    def ai_usage_components(self) -> dict[str, Any]:
        """Fetch the deduped components rollup (one row per
        (ecosystem, name, version)).

        The sidecar exposes this view at ``GET /api/v1/ai-usage/components``;
        it folds across every detector + workspace so the CLI can render
        a true "what SDKs and versions are on this fleet" table without
        re-implementing the join.
        """
        resp = self._session.get(
            f"{self.base_url}/api/v1/ai-usage/components",
            timeout=self.timeout,
            allow_redirects=False,
        )
        resp.raise_for_status()
        return resp.json()

    def ai_usage_ide_plugins(
        self,
        *,
        user: str = "",
        ide: str = "",
        ai_only: bool = False,
        cursor: str = "",
        limit: int = 0,
    ) -> dict[str, Any]:
        """Fetch one page of the IDE extension and plugin inventory."""
        params: dict[str, str] = {}
        if user:
            params["user"] = user
        if ide:
            params["ide"] = ide
        if ai_only:
            params["ai_only"] = "true"
        if cursor:
            params["cursor"] = cursor
        if limit > 0:
            params["limit"] = str(limit)
        resp = self._session.get(
            f"{self.base_url}/api/v1/ai-usage/ide-plugins",
            params=params,
            timeout=self.timeout,
            allow_redirects=False,
        )
        resp.raise_for_status()
        return resp.json()

    def ai_usage_ide_plugins_all(
        self,
        *,
        user: str = "",
        ide: str = "",
        ai_only: bool = False,
        max_pages: int = 64,
    ) -> dict[str, Any]:
        """Fetch every page of the IDE plugin inventory into one payload.

        The first page carries the scope, counts and installations; later
        pages only add plugins. A repeated or missing cursor ends the walk,
        and ``max_pages`` bounds it.
        """
        payload = self.ai_usage_ide_plugins(user=user, ide=ide, ai_only=ai_only)
        plugins = list(payload.get("plugins") or [])
        cursor = str(payload.get("next_cursor") or "")
        seen: set[str] = set()
        pages = 1
        while cursor and cursor not in seen and pages < max_pages:
            seen.add(cursor)
            page = self.ai_usage_ide_plugins(user=user, ide=ide, ai_only=ai_only, cursor=cursor)
            plugins.extend(page.get("plugins") or [])
            cursor = str(page.get("next_cursor") or "")
            pages += 1
        # A plugin names its install; copy the install's remote kind onto it
        # so a ~/.vscode-server row reads differently from the ~/.vscode one.
        remote = {
            str(inst.get("install_id") or ""): str(inst.get("remote_kind") or "")
            for inst in payload.get("installations") or []
            if isinstance(inst, dict)
        }
        for plugin in plugins:
            if isinstance(plugin, dict) and not plugin.get("remote_kind"):
                kind = remote.get(str(plugin.get("install_id") or ""), "")
                if kind:
                    plugin["remote_kind"] = kind
        out = dict(payload)
        out["plugins"] = plugins
        out["next_cursor"] = cursor if pages >= max_pages else ""
        return out

    def ai_usage_component_locations(self, ecosystem: str, name: str) -> dict[str, Any]:
        """Fetch the locations detail for one component (the rows
        from ``ai_signals`` for the latest scan).

        Powered by ``GET /api/v1/ai-usage/components/{ecosystem}/{name}/locations``;
        when ``ai_discovery.store_raw_local_paths`` is set on the sidecar,
        each row may include a ``raw_path`` field, otherwise
        only basenames + path hashes are returned.

        ``ecosystem`` and ``name`` are URL-encoded with ``safe=""``
        so any character (including ``/``, ``?``, ``#``, ``%``,
        whitespace) round-trips intact through the path. The gateway
        parses the path via ``r.URL.EscapedPath()`` and
        ``url.PathUnescape``s each segment, so a percent-encoded
        slash inside a scoped npm name like ``@anthropic-ai/sdk``
        survives the split and the lookup hits the right row.
        """
        url = f"{self.base_url}/api/v1/ai-usage/components/{quote(ecosystem, safe='')}/{quote(name, safe='')}/locations"
        resp = self._session.get(
            url,
            timeout=self.timeout,
            allow_redirects=False,
        )
        resp.raise_for_status()
        return resp.json()

    def ai_usage_component_history(self, ecosystem: str, name: str) -> dict[str, Any]:
        """Fetch up to 50 confidence snapshots for one component
        (most-recent-first) so ``agent components history`` can render
        the trend without recomputing scores.

        ``ecosystem`` and ``name`` are URL-encoded with ``safe=""``
        for the same reason as ``ai_usage_component_locations``.
        """
        url = f"{self.base_url}/api/v1/ai-usage/components/{quote(ecosystem, safe='')}/{quote(name, safe='')}/history"
        resp = self._session.get(
            url,
            timeout=self.timeout,
            allow_redirects=False,
        )
        resp.raise_for_status()
        return resp.json()

    def ai_usage_confidence_policy(self, *, source: str = "merged") -> dict[str, Any]:
        """Fetch the active confidence policy.

        ``source`` is forwarded as a query parameter. ``merged``
        returns whatever the engine currently uses (default + any
        operator override deep-merged on top); ``default`` returns
        the embedded baseline so an operator can diff against their
        override.
        """
        resp = self._session.get(
            f"{self.base_url}/api/v1/ai-usage/confidence/policy",
            params={"source": source},
            timeout=self.timeout,
            allow_redirects=False,
        )
        resp.raise_for_status()
        return resp.json()

    def ai_usage_validate_confidence_policy(self, yaml_text: str) -> dict[str, Any]:
        """Dry-run a candidate policy YAML against the sidecar's
        loader + validator without writing anything to disk.

        The wire format is a JSON envelope ``{"yaml": "<raw YAML>"}``
        (not a raw YAML body) because the sidecar's CSRF gate rejects
        every non-OTLP POST that doesn't advertise
        ``application/json``. See the matching server comment in
        ``handleAIUsageConfidencePolicyValidate`` for context.

        Always returns 200 OK; the response carries a ``valid``
        boolean and (on failure) an ``error`` message so the CLI can
        exit non-zero with the same diagnostic the loader would
        print.
        """
        resp = self._session.post(
            f"{self.base_url}/api/v1/ai-usage/confidence/policy/validate",
            json={"yaml": yaml_text},
            timeout=self.timeout,
            allow_redirects=False,
        )
        if resp.status_code == 413:
            return {"valid": False, "error": "policy file exceeds size limit"}
        resp.raise_for_status()
        return resp.json()

    # ------------------------------------------------------------------
    # Sandbox API
    # ------------------------------------------------------------------

    def _sandbox_call(
        self,
        method: str,
        path: str,
        *,
        params: Mapping[str, Any] | Sequence[tuple[str, str]] | None = None,
        body: Mapping[str, Any] | None = None,
        timeout: float | None = None,
    ) -> Any:
        url = f"{self.base_url}{SANDBOX_API_PREFIX}{path}"
        payload: Any = None
        if method != "GET":
            payload = dict(body or {})
        try:
            resp = self._session.request(
                method,
                url,
                params=params,
                json=payload,
                timeout=timeout or self.timeout,
                allow_redirects=False,
            )
        except requests.HTTPError as exc:
            # The session hook refuses redirects before a body is parsed.
            raise SandboxAPIError(
                "internal", "the DefenseClaw daemon answered with a redirect", detail=str(exc)
            ) from exc
        except requests.ConnectTimeout as exc:
            # Nothing accepted the connection. Windows retries a refused
            # localhost connect for about two seconds, so a stopped daemon
            # shows up there as a connect timeout rather than a refusal.
            raise SandboxAPIError("unavailable", "the DefenseClaw daemon is not reachable", detail=str(exc)) from exc
        except requests.Timeout as exc:
            raise SandboxAPIError(
                "unavailable", "the DefenseClaw daemon did not answer in time", detail=str(exc)
            ) from exc
        except requests.RequestException as exc:
            raise SandboxAPIError("unavailable", "the DefenseClaw daemon is not reachable", detail=str(exc)) from exc
        if not 200 <= resp.status_code < 300:
            raise _sandbox_error(resp)
        try:
            return resp.json()
        except ValueError as exc:
            raise SandboxAPIError("internal", "the DefenseClaw daemon returned a malformed response") from exc

    @staticmethod
    def _sandbox_path(name: str, verb: str = "") -> str:
        path = "/sandboxes/" + quote(name, safe="")
        return f"{path}/{verb}" if verb else path

    @staticmethod
    def _sandbox_object(value: Any, what: str) -> dict[str, Any]:
        if not isinstance(value, dict):
            raise SandboxAPIError("internal", f"the DefenseClaw daemon returned a malformed {what}")
        return value

    def _sandbox_list(self, value: Any, key: str, what: str) -> list[dict[str, Any]]:
        rows = self._sandbox_object(value, what).get(key)
        if not isinstance(rows, list):
            raise SandboxAPIError("internal", f"the DefenseClaw daemon returned a malformed {what}")
        return [row for row in rows if isinstance(row, dict)]

    def sandbox_status(self) -> dict[str, Any]:
        """``GET /api/v1/sandbox/status``: the sandbox subsystem as a whole."""
        return self._sandbox_object(self._sandbox_call("GET", "/status"), "sandbox status")

    def list_sandboxes(self) -> list[dict[str, Any]]:
        """``GET /api/v1/sandbox/sandboxes``: every DefenseClaw sandbox."""
        return self._sandbox_list(self._sandbox_call("GET", "/sandboxes"), "sandboxes", "sandbox list")

    def get_sandbox(self, name: str) -> dict[str, Any]:
        return self._sandbox_object(self._sandbox_call("GET", self._sandbox_path(name)), "sandbox")

    def stop_sandbox(self, name: str) -> dict[str, Any]:
        """Stop a sandbox; it is kept for a later start or connect."""
        result = self._sandbox_call("POST", self._sandbox_path(name, "stop"), timeout=SANDBOX_LIFECYCLE_TIMEOUT)
        return self._sandbox_object(result, "sandbox")

    def start_sandbox(self, name: str, *, no_snapshot: bool = False, new_snapshot: bool = False) -> dict[str, Any]:
        """Start a stopped sandbox (a new session).

        It takes a fresh snapshot unless ``no_snapshot``, or unless the folder
        still holds an earlier session's changes; ``new_snapshot`` takes one
        even then, and undo no longer reverts those changes.
        """
        body: dict[str, Any] = {}
        if no_snapshot:
            body["no_snapshot"] = True
        if new_snapshot:
            body["new_snapshot"] = True
        result = self._sandbox_call(
            "POST", self._sandbox_path(name, "start"), body=body, timeout=SANDBOX_LIFECYCLE_TIMEOUT
        )
        return self._sandbox_object(result, "sandbox")

    def delete_sandbox(self, name: str, *, keep_snapshot: bool = False) -> dict[str, Any]:
        """Delete a sandbox with its providers, binding and (unless kept) snapshot."""
        body = {"keep_snapshot": True} if keep_snapshot else {}
        result = self._sandbox_call("DELETE", self._sandbox_path(name), body=body, timeout=SANDBOX_LIFECYCLE_TIMEOUT)
        return self._sandbox_object(result, "delete result")

    def undo_sandbox(
        self,
        name: str,
        *,
        preview: bool = False,
        keep_refs: bool = False,
        stop: bool = False,
        restart: bool = False,
    ) -> dict[str, Any]:
        """Restore the project to its pre-session snapshot.

        Undo needs the sandbox stopped: ``stop`` stops a running one first and
        ``restart`` starts it again afterwards. ``preview`` changes nothing.
        """
        flags = (("preview", preview), ("keep_refs", keep_refs), ("stop", stop), ("restart", restart))
        body = {key: True for key, value in flags if value}
        result = self._sandbox_call(
            "POST", self._sandbox_path(name, "undo"), body=body, timeout=SANDBOX_LIFECYCLE_TIMEOUT
        )
        return self._sandbox_object(result, "undo result")

    def review_sandbox(self, name: str, *, diff: bool = False) -> dict[str, Any]:
        """The end-of-session review of a mounted project."""
        body = {"diff": True} if diff else {}
        result = self._sandbox_call(
            "POST", self._sandbox_path(name, "review"), body=body, timeout=SANDBOX_LIFECYCLE_TIMEOUT
        )
        return self._sandbox_object(result, "review")

    def accept_sandbox_changes(self, name: str, *, snapshot_created_at: str = "", session: int = 0) -> dict[str, Any]:
        """Record that the user kept the changes on top of a stopped mounted sandbox's undo point.

        Its next start takes a new undo point, whoever starts it.
        ``snapshot_created_at`` names the undo point the changes were
        reviewed against (the sandbox's ``snapshot.created_at``); the daemon
        refuses with ``conflict`` when the sandbox has another one by now.
        ``session`` is the sandbox's ``session`` when they were reviewed; the
        daemon refuses with ``conflict`` when the sandbox was started again
        since.
        """
        body: dict[str, Any] = {"snapshot_created_at": snapshot_created_at} if snapshot_created_at else {}
        if session:
            body["session"] = session
        result = self._sandbox_call(
            "POST", self._sandbox_path(name, "accept"), body=body, timeout=SANDBOX_LIFECYCLE_TIMEOUT
        )
        return self._sandbox_object(result, "sandbox")

    def sandbox_run_log(self, name: str, *, lines: int = 0) -> dict[str, Any]:
        """The log of the sandbox's latest detached run, kept when the daemon last stopped it.

        ``state`` is ``exited`` (with ``exit``) or ``interrupted``, and
        ``log`` the end of the run's output (its last ``lines`` lines when
        given). ``not_found`` when no log was kept.
        """
        params = {"lines": str(lines)} if lines > 0 else None
        result = self._sandbox_call("GET", self._sandbox_path(name, "logs"), params=params)
        return self._sandbox_object(result, "run log")

    def sandbox_destinations(self, name: str) -> dict[str, Any]:
        """The hosts the sandbox reached or tried to reach, by kind (model provider, shadow AI, ...)."""
        result = self._sandbox_call("GET", self._sandbox_path(name, "destinations"))
        return self._sandbox_object(result, "destinations")

    def sandbox_processes(self, name: str) -> dict[str, Any]:
        """A sandbox's process tree (``enabled`` false while it is off)."""
        result = self._sandbox_call("GET", self._sandbox_path(name, "processes"))
        return self._sandbox_object(result, "process list")

    def sandbox_approvals(self, sandbox: str = "") -> list[dict[str, Any]]:
        """Pending asks, optionally for one sandbox."""
        params = {"sandbox": sandbox} if sandbox else None
        return self._sandbox_list(self._sandbox_call("GET", "/approvals", params=params), "approvals", "approval list")

    def decide_sandbox_approval(
        self,
        approval_id: str,
        *,
        approve: bool,
        always: bool = False,
        reason: str = "",
    ) -> dict[str, Any]:
        """Approve or reject one ask; ``always`` keeps the decision for future sandboxes."""
        body: dict[str, Any] = {"decision": "approve" if approve else "reject"}
        if always:
            body["always"] = True
        if reason:
            body["reason"] = reason
        result = self._sandbox_call("POST", "/approvals/" + quote(approval_id, safe=""), body=body, timeout=30)
        return self._sandbox_object(result, "approval result")

    def unblock_sandbox_egress(self, host: str, *, sandbox: str = "", always: bool = False) -> dict[str, Any]:
        """Lift an egress block for one sandbox, or with ``always`` for every sandbox."""
        body: dict[str, Any] = {"host": host}
        if sandbox:
            body["sandbox"] = sandbox
        if always:
            body["always"] = True
        result = self._sandbox_call("POST", "/egress/unblock", body=body, timeout=30)
        return self._sandbox_object(result, "unblock result")

    def sandbox_policy_explain(
        self,
        *,
        sandbox: str = "",
        harness: str = "",
        pack: str = "",
        profile: str = "",
        project: str = "",
        copy: bool = False,
        safe: bool = False,
        yolo: bool = False,
        unmask: Sequence[str] = (),
    ) -> dict[str, Any]:
        """The resolved sandbox posture with provenance (``sandbox policy explain``)."""
        texts = (("sandbox", sandbox), ("harness", harness), ("pack", pack), ("profile", profile), ("project", project))
        params: list[tuple[str, str]] = [(key, value) for key, value in texts if value]
        params += [(key, "true") for key, value in (("copy", copy), ("safe", safe), ("yolo", yolo)) if value]
        params += [("unmask", glob) for glob in unmask]
        result = self._sandbox_call("GET", "/policy/explain", params=params or None)
        return self._sandbox_object(result, "policy explanation")

    def sandbox_activity(self, *, since: int = 0, sandbox: str = "") -> list[dict[str, Any]]:
        """Buffered activity events after sequence number ``since``."""
        params: dict[str, str] = {}
        if since > 0:
            params["since"] = str(since)
        if sandbox:
            params["sandbox"] = sandbox
        result = self._sandbox_call("GET", "/activity", params=params or None)
        return self._sandbox_list(result, "events", "activity feed")

    def open_sandbox_activity_stream(
        self,
        *,
        since: int = 0,
        sandbox: str = "",
        read_timeout: float = SANDBOX_STREAM_READ_TIMEOUT,
    ) -> SandboxActivityStream:
        """Open the live activity feed (server-sent events), replaying after ``since``."""
        params: dict[str, str] = {"follow": "true"}
        if since > 0:
            params["since"] = str(since)
        if sandbox:
            params["sandbox"] = sandbox
        try:
            resp = self._session.get(
                f"{self.base_url}{SANDBOX_API_PREFIX}/activity",
                params=params,
                headers={"Accept": "text/event-stream"},
                stream=True,
                timeout=(self.timeout, read_timeout),
                allow_redirects=False,
            )
        except requests.HTTPError as exc:
            raise SandboxAPIError(
                "internal", "the DefenseClaw daemon answered with a redirect", detail=str(exc)
            ) from exc
        except requests.RequestException as exc:
            raise SandboxAPIError("unavailable", "the DefenseClaw daemon is not reachable", detail=str(exc)) from exc
        if resp.status_code != 200:
            try:
                raise _sandbox_error(resp)
            finally:
                resp.close()
        return SandboxActivityStream(resp)

    def is_running(self) -> bool:
        try:
            self.health()
            return True
        except (requests.RequestException, ValueError):
            return False


# ---------------------------------------------------------------------------
# Binary resolver
# ---------------------------------------------------------------------------
#
# Every caller that needs to shell out to the Go sidecar used to write
# ``shutil.which("defenseclaw-gateway")`` inline and treat a ``None``
# result as "not installed".  That silently misbehaves right after
# ``make all``: the binary is installed at ``~/.local/bin/defenseclaw-
# gateway`` (the ``INSTALL_DIR`` in the ``Makefile``) but the user's
# current shell hasn't picked up the ``PATH`` entry that ``scripts/
# add-to-path.sh`` just appended to their rc file.  Opening a new shell
# (or ``source``ing the rc file) fixes it, but we should not make users
# debug that to run ``defenseclaw tui``.  The helper below centralises
# the lookup and adds a fallback to the canonical install path so the
# CLI stays usable in the very same shell that ran ``make all``.







def resolve_gateway_binary() -> str | None:
    """Return the first resolvable path to the gateway binary, or ``None``.

    Resolution order:

    1. The verified sibling from a native Windows installation.  The native
       launcher supplies ``DEFENSECLAW_INSTALL_ROOT`` only after validating
       install state; this helper additionally requires ``sys.executable`` to
       be that root's embedded Python runtime.  This path deliberately wins
       over the working directory, overrides, and ``PATH`` so an unrelated
       ``defenseclaw-gateway.exe`` cannot shadow the installed service.
    2. ``DEFENSECLAW_GATEWAY_BIN`` — explicit env override used by
       tests, packagers, and vendored distributions that drop the
       binary somewhere non-standard.  Returned verbatim (even when the
       file is missing) so the real ``exec`` error surfaces to the
       caller rather than a generic "not found" from here.
    3. The directory of the ``defenseclaw`` launcher this process runs as,
       where the installers put the gateway too. It comes before ``PATH``
       because a shell opened before the install can still list an older
       DefenseClaw (a 0.8.x Setup install, say) first, and that gateway
       rejects this release's config (GAP-0099). A CI job with a bare
       ``PATH`` and its own ``HOME`` finds it too.
    4. ``shutil.which(GATEWAY_BIN_NAME)`` — honours ``PATH``.  The
       happy path for installed releases and for users whose shell has
       already sourced the updated rc file.
    5. :func:`canonical_install_path` — the ``~/.local/bin`` fallback
       that keeps ``defenseclaw tui`` working in the same shell that
       just ran ``make all``.
    6. The enterprise package's gateway on a managed Linux or macOS host.

    ``None`` only if every option above fails to resolve to a runnable
    file on disk.  Callers own the user-facing error message.
    """
    packaged_root = packaged_windows_install_root()
    if packaged_root:
        # A corroborated package must fail closed when its sibling is missing;
        # never fall through to a working-directory/PATH shadow.
        return packaged_windows_gateway_path()

    # The installers put both binaries in one directory: the gateway next to
    # this launcher is this release's own, so it wins over a PATH that lists
    # an older install first (GAP-0099), and a CI job that runs
    # ~/.local/bin/defenseclaw with a bare PATH (and its own HOME) still
    # finds it (GAP-0253).
    via_path = path_gateway()
    if via_path:
        return via_path

    canonical = canonical_install_path()
    if _is_runnable_file(canonical):
        return canonical

    return _managed_gateway_binary()


#: The gateway each managed runtime descriptor's package installs.
_MANAGED_GATEWAY_BINARIES = {
    "/etc/defenseclaw/managed-runtime.json": "/opt/defenseclaw/bin/defenseclaw-gateway",
    "/opt/cisco/defenseclaw/etc/managed-runtime.json": "/opt/cisco/defenseclaw/bin/defenseclaw-gateway",
}


def _managed_gateway_binary() -> str | None:
    """The enterprise package's gateway on a managed Linux or macOS host.

    It is not on the PATH of an administrator's shell, and the answer to "gateway
    not found" there must not be ``defenseclaw upgrade``, which a managed
    device refuses (GAP-0168).
    """
    from defenseclaw.upgrade_shim import managed_descriptor

    binary = _MANAGED_GATEWAY_BINARIES.get(managed_descriptor() or "")
    return binary if binary and _is_runnable_file(binary) else None


# What the CLI stubs say when no gateway binary resolves: not found is not
# "not installed", since a CI job's bare PATH misses it too (GAP-0253).
GATEWAY_NOT_FOUND_MESSAGE = (
    "defenseclaw-gateway was not found on PATH, next to this defenseclaw or in ~/.local/bin: put the directory "
    "that holds it on PATH (a CI job's PATH, for one), or install it with 'defenseclaw upgrade' "
    "(or 'make gateway-install' in a source checkout)"
)








def resolve_trusted_gateway_binary() -> str | None:
    """Return :func:`resolve_gateway_binary` for helpers whose answer is trusted.

    The canonical config and rule-pack helpers run the gateway binary and act
    on what it prints, and Doctor runs them on every check. On Linux and
    macOS a binary found on ``PATH`` or in ``~/.local/bin`` must pass the
    custody check the gateway lifecycle uses: held only by root or this
    account, with no group- or world-writable file or parent directory. A
    path another account could replace was run as it was. An explicit
    ``DEFENSECLAW_GATEWAY_BIN`` (a ``.env`` cannot set it) and the verified
    Windows package sibling are used as they are.

    Raises :class:`defenseclaw.file_permissions.UnsafePathError` for a binary
    that fails the check.
    """

    binary = resolve_gateway_binary()
    if not binary or os.name == "nt" or os.environ.get("DEFENSECLAW_GATEWAY_BIN", "").strip():
        return binary
    from defenseclaw.file_permissions import UnsafePathError, trusted_posix_executable_path

    try:
        return trusted_posix_executable_path(binary)
    except UnsafePathError as exc:
        raise UnsafePathError(f"refusing to run {binary}: {exc}", code=exc.code) from exc


def packaged_windows_gateway_path() -> str | None:
    """Return the gateway sibling for a corroborated native Windows runtime.

    ``DEFENSECLAW_INSTALL_ROOT`` is not trusted by itself: developer shells and
    child processes may set arbitrary environment values.  A packaged CLI is
    recognized only when the current interpreter is the embedded Python at the
    same root and the sibling gateway is runnable.  Native setup can then use
    this absolute path for every lifecycle operation without Windows' current-
    directory executable search taking precedence over ``PATH``.
    """

    root = packaged_windows_install_root()
    if not root:
        return None

    candidate = os.path.join(root, "bin", "defenseclaw-gateway.exe")
    if _is_runnable_file(candidate):
        return os.path.abspath(candidate)
    return None


def packaged_windows_install_root() -> str | None:
    """Return a native install root corroborated by the running interpreter."""

    if os.name != "nt":
        return None

    install_root = os.environ.get("DEFENSECLAW_INSTALL_ROOT", "").strip()
    if not install_root or "\x00" in install_root or not os.path.isabs(install_root):
        return None

    root = os.path.abspath(install_root)
    expected_python = os.path.join(root, "runtime", "python", "python.exe")
    try:
        actual_python = os.path.normcase(os.path.realpath(sys.executable))
        packaged_python = os.path.normcase(os.path.realpath(expected_python))
    except OSError:
        return None
    if actual_python != packaged_python:
        return None
    return root




#: Start of the ``failure`` reason of :func:`local_policy_digest` for each way
#: the gateway executable itself cannot run, so a caller can tell those causes
#: (which need the install or its permissions corrected, not the digest command
#: run again) from a gateway that ran and failed.
GATEWAY_EXECUTABLE_MISSING = "no trusted defenseclaw-gateway executable is installed"
GATEWAY_EXECUTABLE_UNVERIFIED = "no trusted defenseclaw-gateway executable could be verified"
GATEWAY_EXECUTABLE_NOT_STARTED = "the gateway executable could not be started"


def gateway_executable_problem(reason: str) -> str | None:
    """``"missing"``, ``"unverified"`` or ``"not-started"`` when *reason* (a
    :func:`local_policy_digest` failure) says the gateway executable cannot
    run at all; None for a gateway that ran and failed."""

    for problem, prefix in (
        ("missing", GATEWAY_EXECUTABLE_MISSING),
        ("unverified", GATEWAY_EXECUTABLE_UNVERIFIED),
        ("not-started", GATEWAY_EXECUTABLE_NOT_STARTED),
    ):
        if reason.startswith(prefix):
            return problem
    return None


def local_policy_digest(cfg: Any, *, timeout: float = 60, failure: list[str] | None = None) -> dict | None:
    """Compute effective_policy_digest from disk with the installed gateway
    (``defenseclaw-gateway policy digest --json``); None when it cannot.

    The gateway reads config.yaml from the install home, which is not the
    data_dir once ``defenseclaw config set data_dir`` moved the store, so it
    is started with :func:`gateway_home_for_data_dir`, the home the running
    gateway uses (GAP-0844). When *failure* is given, the reason the digest
    was unavailable is appended to it, for the caller to name.
    """

    def unavailable(reason: str) -> None:
        if failure is not None:
            failure.append(reason)
        return None

    try:
        binary = resolve_trusted_gateway_binary()
    except OSError as exc:
        return unavailable(f"{GATEWAY_EXECUTABLE_UNVERIFIED} ({exc})")
    if not binary:
        return unavailable(GATEWAY_EXECUTABLE_MISSING)
    env = dict(os.environ)
    data_dir = getattr(cfg, "data_dir", "") or ""
    if data_dir:
        from defenseclaw.config import gateway_home_for_data_dir

        env["DEFENSECLAW_HOME"] = gateway_home_for_data_dir(data_dir)
    try:
        proc = subprocess.run(
            [binary, "policy", "digest", "--json"],
            capture_output=True,
            text=True,
            timeout=timeout,
            env=env,
            check=False,
        )
    except OSError as exc:
        return unavailable(f"{GATEWAY_EXECUTABLE_NOT_STARTED}: {binary} ({exc})")
    except subprocess.SubprocessError as exc:
        return unavailable(f"the gateway policy digest command did not finish ({exc})")
    if proc.returncode != 0:
        detail = " ".join((proc.stderr or proc.stdout or "").split())[:200]
        return unavailable(
            f"the gateway policy digest command failed: {detail}"
            if detail
            else "the gateway policy digest command failed"
        )
    try:
        report = json.loads(proc.stdout)
    except ValueError:
        return unavailable("the gateway policy digest command printed no JSON")
    if isinstance(report, dict) and report.get("effective_digest"):
        return report
    return unavailable("the gateway policy digest command reported no digest")
