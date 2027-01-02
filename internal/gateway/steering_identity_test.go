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

package gateway

import (
	"bufio"
	"encoding/json"
	"os"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/config"
)

func loadIdentityAnswers(t *testing.T, connector string) map[[2]string]identityAnswer {
	t.Helper()
	f, err := os.Open(steeringOffAnswersFile(connector))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	answers := map[[2]string]identityAnswer{}
	lines := bufio.NewScanner(f)
	lines.Buffer(nil, 1<<20)
	for lines.Scan() {
		var answer identityAnswer
		if err := json.Unmarshal(lines.Bytes(), &answer); err != nil {
			t.Fatal(err)
		}
		answers[[2]string{answer.Deployment, answer.Case}] = answer
	}
	if err := lines.Err(); err != nil {
		t.Fatal(err)
	}
	return answers
}

// With steering off, and with steering on in a deployment that excludes it,
// every answer of identityConnectors is the build before steering's, byte for
// byte (steering_identity_record_test.go).
func TestSteeringOffAnswersAreThoseBeforeSteering(t *testing.T) {
	on, off := true, false
	entry := config.GuardrailSteeringEntry{ID: "OPS-DELETE", FindingPattern: "CMD-RM-RF", Preventive: true,
		Why:     "Deleted files cannot be recovered later.",
		Instead: "Move the folder to the project trash directory instead of deleting it."}
	for _, connector := range identityConnectors {
		want, deployments := loadIdentityAnswers(t, connector), identityDeployments(connector)
		if cases := len(identityCases(connector)); len(want) != cases*len(deployments) {
			t.Fatalf("%s has %d answers, want %d", steeringOffAnswersFile(connector), len(want), cases*len(deployments))
		}
		for _, variant := range []struct {
			name  string
			steer func(*config.Config)
			on    bool
		}{
			{"unset", func(*config.Config) {}, false},
			{"switched off", func(cfg *config.Config) { cfg.Guardrail.Rules.SteeringEnabled = &off }, false},
			{"entries without on", func(cfg *config.Config) {
				cfg.Guardrail.Rules.Steering = []config.GuardrailSteeringEntry{entry}
			}, false},
			{"off for the connector", func(cfg *config.Config) {
				cfg.Guardrail.Rules.SteeringEnabled = &on
				cfg.Guardrail.Connectors = map[string]config.PerConnectorGuardrailConfig{
					connector: {Rules: &config.GuardrailRulesConfig{SteeringEnabled: &off}},
				}
			}, false},
			{"on", func(cfg *config.Config) { cfg.Guardrail.Rules.SteeringEnabled = &on }, true},
			{"on with entries", func(cfg *config.Config) {
				cfg.Guardrail.Rules.SteeringEnabled = &on
				cfg.Guardrail.Rules.Steering = []config.GuardrailSteeringEntry{entry}
			}, true},
		} {
			for _, deployment := range deployments {
				if variant.on && deployment.steers {
					continue
				}
				t.Run(connector+"/"+variant.name+"/"+deployment.name, func(t *testing.T) {
					for _, got := range identityAnswers(t, connector, deployment, variant.steer) {
						if expected := want[[2]string{got.Deployment, got.Case}]; got != expected {
							t.Errorf("%s:\n got %d %s %s\nwant %d %s %s", got.Case, got.Status, got.ContentType, got.Body,
								expected.Status, expected.ContentType, expected.Body)
						}
					}
				})
			}
		}
	}
}
