// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//
// SPDX-License-Identifier: Apache-2.0

//go:build linux || darwin

package gateway

import (
	"context"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/openshell/sandboxapi"
	"github.com/defenseclaw/defenseclaw/internal/sandboxrelay"
)

// conflictOpenShell is the fixture's OpenShell with an install the
// organization's pin cannot run (SetupConflict, rel-1-0-10:GAP-1781).
type conflictOpenShell struct {
	*fakeOpenShell
	reason, recovery string
}

func (c conflictOpenShell) SetupConflict(context.Context, sandboxrelay.DaemonSettings) (string, string) {
	return c.reason, c.recovery
}

// rel-1-0-10:GAP-2109: while the account's profile refuses sandboxes, the
// daemon's status names that refusal in managed.unavailable and in reason,
// whatever the install says, and gives no install recovery step: the TUI
// reads this status and must not show the install text, or the ready
// headline, to an account its profile refuses. An allowed account keeps the
// install text and its recovery step, and an allowed account with nothing in
// the way keeps an empty managed.unavailable.
func TestSandboxDaemonStatusNamesTheProfileThatRefusesTheAccount(t *testing.T) {
	const installText = "the OpenShell database was migrated by a newer OpenShell; this OpenShell cannot open it"
	for _, tc := range []struct {
		name              string
		conflict, allowed bool
	}{
		{"profile refuses, install fine", false, false},
		{"profile refuses, install conflict", true, false},
		{"profile allows, install conflict", true, true},
		{"profile allows, install fine", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newSandboxDaemonFixture(t, func(o *SandboxDaemonOptions) {
				o.Settings.Operational.Harnesses = []string{"claudecode"}
				if tc.conflict {
					o.openShell = conflictOpenShell{fakeOpenShell: o.openShell.(*fakeOpenShell), reason: installText,
						recovery: "move the OpenShell database aside"}
				}
			})
			f.relay.explain = func(sandboxrelay.ExplainRequest) (sandboxapi.ManagedExplain, error) {
				return sandboxapi.ManagedExplain{Profile: "no-sandboxes", Allowed: tc.allowed}, nil
			}
			f.run(t)
			st, err := sandboxapi.NewUnixClient(f.socket).Status(context.Background())
			if err != nil || st.Managed == nil {
				t.Fatalf("status = %+v, %v", st, err)
			}
			m := st.Managed
			switch {
			case !tc.allowed:
				if !m.AccountDenied || st.ManagedOff() != sandboxapi.ManagedOffProfile {
					t.Fatalf("status of a refused account is kind %d, managed %+v", st.ManagedOff(), m)
				}
				if m.Unavailable != sandboxapi.AccountNotAllowedReason || m.Recovery != "" {
					t.Errorf("managed.unavailable = %q, managed.recovery = %q; want the profile's refusal and no install step",
						m.Unavailable, m.Recovery)
				}
				if !st.Available && st.Reason != sandboxapi.AccountNotAllowedReason {
					t.Errorf("reason = %q; want the profile's refusal", st.Reason)
				}
			case tc.conflict:
				if m.AccountDenied || m.Unavailable != installText || m.Recovery == "" || st.Available || st.Reason != installText {
					t.Errorf("allowed account with an install conflict: available %v, reason %q, managed %+v", st.Available, st.Reason, m)
				}
			default:
				if m.AccountDenied || m.Unavailable != "" || m.Recovery != "" {
					t.Errorf("allowed account: managed %+v", m)
				}
			}
		})
	}
}
