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
	"os"
	"path/filepath"
	"slices"
	"testing"

	"gopkg.in/yaml.v3"
)

type gap2427PackRule struct {
	ID         string `yaml:"id"`
	Expression string `yaml:"expression"`
	Pattern    string `yaml:"pattern"`
	Severity   string `yaml:"severity"`
}

// The technique rules fire only from their code owner: a pack expression or
// pattern would be a semantic rule with no owner, which enforces at CRITICAL
// in every tier wherever it matches.
func TestGAP2427TechniqueRulesFireOnlyFromTheirOwner(t *testing.T) {
	for _, pack := range []string{"default", "permissive", "strict"} {
		raw, err := os.ReadFile(filepath.Join("..", "..", "policies", "guardrail", pack, "rules", "commands.yaml"))
		if err != nil {
			t.Fatal(err)
		}
		var doc struct {
			Rules []gap2427PackRule `yaml:"rules"`
		}
		if err := yaml.Unmarshal(raw, &doc); err != nil {
			t.Fatal(err)
		}
		for _, id := range gap2427Rules {
			index := slices.IndexFunc(doc.Rules, func(r gap2427PackRule) bool { return r.ID == id })
			if index < 0 {
				t.Errorf("%s: no rule %s", pack, id)
				continue
			}
			if r := doc.Rules[index]; r.Expression != "" || r.Pattern != "a^" || r.Severity != "CRITICAL" {
				t.Errorf("%s %s: expression %q pattern %q severity %q, want no expression, a^, CRITICAL", pack, id, r.Expression, r.Pattern, r.Severity)
			}
		}
	}
	for _, rule := range windowsTechniqueScopeRules {
		if !rule.tiered || !slices.Contains(gap2427Rules, rule.ruleID) {
			t.Errorf("%s: tiered %v, listed %v", rule.ruleID, rule.tiered, slices.Contains(gap2427Rules, rule.ruleID))
		}
	}
	if len(windowsTechniqueScopeRules) != len(gap2427Rules) {
		t.Errorf("%d technique rules, want %d", len(windowsTechniqueScopeRules), len(gap2427Rules))
	}
}
