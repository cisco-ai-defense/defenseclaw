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

package config

import "testing"

// The setup-time Hermes mode follows the order a hook request uses: a
// cascade lock on mode, then the identity guardrail profile's own mode,
// win over every named profile's mode.
func TestHermesStrictestModeKeepsTheLockedAndIdentityProfileMode(t *testing.T) {
	cases := []struct {
		name        string
		lock        bool
		profileMode string
		beta        string
		want        string
	}{
		{name: "a profile in action raises observe", beta: "action", want: "action"},
		{name: "a lock on mode keeps observe", lock: true, beta: "action", want: "observe"},
		{name: "the identity profile mode keeps observe", profileMode: "observe", beta: "action", want: "observe"},
		{name: "a lock with every profile in observe", lock: true, beta: "observe", want: "observe"},
		{name: "no named profiles", want: "observe"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &Config{}
			cfg.Guardrail.Mode = "observe"
			if tc.lock {
				cfg.Guardrail.Cascade.Admin.Locked = []string{"mode"}
			}
			cfg.Guardrail.profileMode = tc.profileMode
			if tc.beta != "" {
				cfg.Connectors.Hermes.Profiles = map[string]HermesProfileConfig{"beta": {Mode: tc.beta}}
			}
			if got := cfg.HermesStrictestMode(); got != tc.want {
				t.Fatalf("HermesStrictestMode = %q, want %q", got, tc.want)
			}
			if got := cfg.SetupGuardrailModeForConnector("hermes"); got != tc.want {
				t.Fatalf("SetupGuardrailModeForConnector(hermes) = %q, want %q", got, tc.want)
			}
			// A hook request from beta resolves to the same mode.
			if got := cfg.WithHermesProfileMode(tc.beta).EffectiveGuardrailModeForConnector("hermes"); got != tc.want {
				t.Fatalf("request mode for beta = %q, want %q", got, tc.want)
			}
		})
	}
}
