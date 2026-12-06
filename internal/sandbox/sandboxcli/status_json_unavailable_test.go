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

//go:build !windows

package sandboxcli

import (
	"encoding/json"
	"strings"
	"testing"
)

// rel-1-0-10:GAP-2110: managed.unavailable is "" only when sandboxes can run
// for the account (sandboxapi.ManagedStatus.Unavailable). While another
// account holds the computer's gateway, or an older daemon reports sandboxes
// off under a setting the organization manages, `sandbox status --output
// json` says why there too; reason keeps its text, and a status with
// sandboxes on keeps "".
func TestStatusJSONManagedUnavailableIsSetWhileSandboxesAreOff(t *testing.T) {
	withManagedHost(t)
	for _, tc := range []struct {
		name               string
		enabled, available bool
		elsewhere          string
		want, reason       string
	}{
		{"another account holds the gateway", true, false, "another account", "another account", "another account is using them"},
		{"off under a managed setting", false, false, "", "organization manages this setting", "organization manages this setting"},
		{"sandboxes on", true, true, "", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ta, _ := profileRefusedFixture(t, "")
			ta.daemon.status.Enabled, ta.daemon.status.Available = tc.enabled, tc.available
			ta.daemon.status.GatewayElsewhere = tc.elsewhere
			ta.daemon.status.Managed.Unavailable, ta.daemon.status.Managed.Recovery = "", ""
			ta.out.Reset()
			if err := ta.Status(bg, "", OutputJSON); err != nil {
				t.Fatal(err)
			}
			var got struct {
				Reason  string `json:"reason"`
				Managed struct {
					Unavailable string `json:"unavailable"`
				} `json:"managed"`
			}
			if err := json.Unmarshal(ta.out.Bytes(), &got); err != nil {
				t.Fatalf("status --json: %v\n%s", err, ta.out.String())
			}
			if tc.want == "" {
				if got.Managed.Unavailable != "" {
					t.Fatalf("managed.unavailable = %q with sandboxes on", got.Managed.Unavailable)
				}
				return
			}
			if !strings.Contains(got.Managed.Unavailable, tc.want) || !strings.Contains(got.Reason, tc.reason) {
				t.Errorf("reason = %q, managed.unavailable = %q; want both to say %q", got.Reason, got.Managed.Unavailable, tc.want)
			}
			// The JSON names nobody, and the status the CLI holds is unchanged.
			if strings.Contains(got.Managed.Unavailable, "uid") || ta.daemon.status.Managed.Unavailable != "" {
				t.Errorf("managed.unavailable = %q, daemon status changed to %q", got.Managed.Unavailable, ta.daemon.status.Managed.Unavailable)
			}
		})
	}
}
