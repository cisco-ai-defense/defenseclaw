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

package cli

import (
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/config"
)

// Connector reconcile renders and records Hermes with the mode setup uses:
// the strictest named-profile mode, not the hermes connector mode alone.
func TestReconcileConnectorOptsUsesTheHermesSetupMode(t *testing.T) {
	old := cfg
	t.Cleanup(func() { cfg = old })
	cases := []struct {
		name, connector, mode, beta, want string
	}{
		{name: "hermes observe with a profile in action", connector: "hermes", mode: "observe", beta: "action", want: "action"},
		{name: "hermes observe with a profile in observe", connector: "hermes", mode: "observe", beta: "observe", want: "observe"},
		{name: "hermes action with a profile in observe", connector: "hermes", mode: "action", beta: "observe", want: "action"},
		{name: "hermes observe without profiles", connector: "hermes", mode: "observe", want: "observe"},
		{name: "codex observe beside a hermes profile in action", connector: "codex", mode: "observe", beta: "action", want: "observe"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := config.DefaultConfig()
			c.DataDir = t.TempDir()
			c.Guardrail.Connector = tc.connector
			c.Guardrail.Mode = tc.mode
			if tc.beta != "" {
				c.Connectors.Hermes.Profiles = map[string]config.HermesProfileConfig{"beta": {Mode: tc.beta}}
			}
			cfg = c
			if got := reconcileConnectorOpts(c.DataDir, tc.connector).GuardrailMode; got != tc.want {
				t.Fatalf("reconcile GuardrailMode = %q, want %q (setup mode %q)", got, tc.want, c.SetupGuardrailModeForConnector(tc.connector))
			}
		})
	}
}
