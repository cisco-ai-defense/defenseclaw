// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package observability

import "testing"

func TestAgentIdentityAttributesAreLogsAndSpansOnlyNeverMetrics(t *testing.T) {
	forbiddenOnMetrics := map[string]bool{
		"defenseclaw.agent.identity.id":          true,
		"defenseclaw.agent.identity.verified":    true,
		"defenseclaw.agent.install.root":         true,
		"defenseclaw.agent.install.claimed_root": true,
		"host.id":                                true,
	}
	requiredOnHookDecision := map[string]bool{
		"defenseclaw.agent.identity.id":          false,
		"defenseclaw.agent.identity.verified":    false,
		"defenseclaw.agent.install.root":         false,
		"defenseclaw.agent.install.claimed_root": false,
		"host.id":                                false,
	}

	contracts := generatedFamilyBaseContracts()
	for id, contract := range contracts {
		for _, field := range contract.fields {
			if contract.identity.Signal == SignalMetrics && forbiddenOnMetrics[field.key] {
				t.Fatalf("metric family %s must never include high-cardinality identity attribute %q", id, field.key)
			}
			if id == "log.compat.hook_decision" {
				if _, tracked := requiredOnHookDecision[field.key]; tracked {
					requiredOnHookDecision[field.key] = true
				}
			}
		}
	}
	for key, seen := range requiredOnHookDecision {
		if !seen {
			t.Fatalf("log.compat.hook_decision missing required attribute %q", key)
		}
	}
}
