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

import json
import re
from pathlib import Path
from typing import Any

import pytest
from defenseclaw.tui.panels.sandboxes import SandboxesPanelModel
from defenseclaw.tui.services import sandbox_state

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


def test_managed_off_reason_copies_match_go() -> None:
    # The status payload carries prose. The TUI compares the organization
    # reason to that prose and supplies the account reason for older daemons.
    root = Path(__file__).resolve().parents[3]
    if not (root / "go.mod").is_file():
        pytest.skip("Go sources not in this checkout")
    # Found by name: the package moved (internal/openshell to internal/sandbox),
    # and a checkout with Go sources but without the file must fail, not skip.
    sources = sorted(root.glob("internal/**/sandboxapi/errors.go"))
    assert len(sources) == 1, f"want one sandboxapi/errors.go under internal/, found {sources}"
    go = sources[0].read_text(encoding="utf-8")

    organization = re.search(r'^\s*const OrganizationOffReason = ("[^"\n]*")$', go, re.MULTILINE)
    account_tail = re.search(r'^\s*const accountNotAllowedTail = ("[^"\n]*")$', go, re.MULTILINE)
    account_prefix = re.search(
        r'^\s*AccountNotAllowedReason\s*=\s*("[^"\n]*")\s*\+\s*accountNotAllowedTail$',
        go,
        re.MULTILINE,
    )
    assert organization is not None and account_tail is not None and account_prefix is not None, (
        "Managed-off Go declarations changed; update how this test reads the reasons"
    )
    assert sandbox_state.ORGANIZATION_OFF_REASON == json.loads(organization[1])
    assert sandbox_state.ACCOUNT_NOT_ALLOWED_REASON == json.loads(account_prefix[1]) + json.loads(account_tail[1])
