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

"""Why sandboxes are off on a managed computer, in the order the CLI gives it."""

from __future__ import annotations

from typing import Any

from defenseclaw.tui.panels.sandboxes import SandboxesPanelModel

STATUS = {
    "enabled": True,
    "available": True,
    "gateway": {"name": "openshell", "version": "0.1.5", "healthy": True},
    "sandboxes": 1,
    "running": 0,
}


# rel-1-0-10 GAP-2109: the panel follows Go Status.ManagedOff. A profile that
# refuses the account (managed.account_denied) is named before the install
# text and is never the ready headline; the organization's switch comes before
# another account's gateway.
_INSTALL_TEXT = "OpenShell 0.1.3 runs no DefenseClaw sandbox; your organization requires 0.1.5"
_REFUSED = "Your organization doesn't allow sandboxes for your account. Need an exception? Contact it-help@example.com"


def _managed_status(**managed: Any) -> dict[str, Any]:
    return {**STATUS, "managed": {"profile": "no-sandboxes", "request_access": "it-help@example.com", **managed}}


def test_a_profile_that_refuses_the_account_is_not_the_ready_headline() -> None:
    model = SandboxesPanelModel()
    model.set_snapshot(_managed_status(account_denied=True), [], [])
    assert model.status.managed is not None and model.status.managed.account_denied
    assert model.state() == "unavailable"
    assert model.headline() == _REFUSED
    assert model.overview_line() == "Sandboxes unavailable: your organization doesn't allow sandboxes for your account"


def test_a_profile_that_refuses_the_account_is_named_over_the_install_text() -> None:
    model = SandboxesPanelModel()
    status = _managed_status(account_denied=True, unavailable=_INSTALL_TEXT, recovery="move the database aside")
    model.set_snapshot({**status, "available": False, "reason": _INSTALL_TEXT}, [], [])
    assert model.headline() == _REFUSED and _INSTALL_TEXT not in model.off_hint()


def test_the_organizations_switch_comes_before_another_accounts_gateway() -> None:
    model = SandboxesPanelModel()
    status = _managed_status(unavailable="sandboxes are turned off by your organization", account_denied=True)
    model.set_snapshot({**status, "enabled": False, "available": False, "gateway_elsewhere": "another account"}, [], [])
    assert model.headline() == (
        "Sandboxes aren't available on this computer: sandboxes are turned off by your organization. "
        "Need an exception? Contact it-help@example.com"
    )


def test_an_allowed_account_and_another_accounts_gateway_read_as_before() -> None:
    model = SandboxesPanelModel()
    model.set_snapshot(_managed_status(), [], [])
    assert model.state() == "ready" and "doesn't allow" not in model.headline()
    model.set_snapshot({**_managed_status(account_denied="yes"), "available": True}, [], [])
    assert model.state() == "ready"
    model.set_snapshot({**_managed_status(), "available": False, "gateway_elsewhere": "another account"}, [], [])
    assert model.headline() == (
        "Sandboxes aren't available for your account right now: another account is using them. "
        "Need an exception? Contact it-help@example.com"
    )
    model.set_snapshot({**_managed_status(unavailable=_INSTALL_TEXT), "available": False}, [], [])
    assert model.headline().startswith(f"Sandboxes aren't available on this computer: {_INSTALL_TEXT}")
