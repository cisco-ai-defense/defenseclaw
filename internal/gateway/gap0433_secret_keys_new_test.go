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
	"path/filepath"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/guardrail"
)

// TestGAP0433ShippedPacksCarryTheBuiltinKeys: the built-in key vocabulary
// is complete, and each bundled pack's SEC-SECRET-ASSIGN has no keys block,
// so it reads that vocabulary: the verdicts the bundled packs gave when they
// carried the same lists (until rel-1-0-10:GAP-2331, whose 1.0.10 installer
// refused the block), and when the words were a Go map.
func TestGAP0433ShippedPacksCarryTheBuiltinKeys(t *testing.T) {
	builtin := builtinSecretAssignmentKeys()
	if len(builtin.words) != 11 || len(builtin.prefixes) != 31 || len(builtin.suffixes) != 62 {
		t.Fatalf("built-in key vocabulary: %d words, %d prefixes, %d suffixes, want 11, 31, 62",
			len(builtin.words), len(builtin.prefixes), len(builtin.suffixes))
	}
	for _, tier := range []string{"default", "strict", "permissive"} {
		rp, err := guardrail.LoadRulePack(filepath.Join(guardrailPoliciesRoot(t), tier))
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for _, file := range rp.RuleFiles {
			for index := range file.Rules {
				if file.Rules[index].ID == secretAssignmentRuleID {
					found = true
					if file.Rules[index].Keys != nil {
						t.Fatalf("%s: SEC-SECRET-ASSIGN carries a keys block", tier)
					}
				}
			}
		}
		if !found {
			t.Fatalf("%s: no SEC-SECRET-ASSIGN", tier)
		}
	}
}
