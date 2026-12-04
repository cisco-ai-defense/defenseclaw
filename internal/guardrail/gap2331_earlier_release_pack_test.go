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

package guardrail

import (
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// The rule-pack schema of the 1.0.10 loader (a64bfdb931 rulepack.go): the
// YAML files its inventory recognizes and the fields its strict decoder
// knows in a rules file.
var (
	gap2331EarlierJudgeNames    = []string{"exfil", "injection", "pii", "tool-injection"}
	gap2331EarlierRulesFileKeys = []string{"version", "category", "rules"}
	gap2331EarlierRuleKeys      = []string{
		"id", "pattern", "expression", "tool_call_only", "title", "severity", "confidence", "tags", "enabled", "migrated_literal",
	}
)

// gap2331EarlierRecognizes is isRecognizedRulePackYAML at a64bfdb931.
func gap2331EarlierRecognizes(rel string) bool {
	if path.Ext(rel) != ".yaml" {
		return false
	}
	switch rel {
	case "suppressions.yaml", "sensitive-tools.yaml", "rules/local-patterns.yaml":
		return true
	}
	for _, name := range gap2331EarlierJudgeNames {
		if rel == path.Join("judge", name+".yaml") {
			return true
		}
	}
	return path.Dir(rel) == "rules" && path.Base(rel) != "local-patterns.yaml"
}

// TestGAP2331BundledPacksReadByTheEarlierRelease: the bundled packs stay in
// the 1.0.10 pack format. init seeds them into the data dir, and the 1.0.10
// installer run over this release (a move back without 'defenseclaw
// rollback') checks the seeded copies with the 1.0.10 loader before it
// changes anything. At 029d42b173 they carried tiers.yaml and a keys block
// in rules/secrets.yaml, and that installer refused both ("rule pack
// inventory_unexpected at tiers.yaml", then yaml_invalid at
// rules/secrets.yaml). Their content is built in (decide.Builtin(), the
// gateway's SEC-SECRET-ASSIGN vocabulary), so the bundled packs leave both
// out and decide the same; a custom pack may still carry them.
func TestGAP2331BundledPacksReadByTheEarlierRelease(t *testing.T) {
	root := filepath.Join("..", "..", "policies", "guardrail")
	for _, tier := range []string{"default", "permissive", "strict"} {
		dir := filepath.Join(root, tier)
		files := 0
		err := filepath.WalkDir(dir, func(full string, entry fs.DirEntry, err error) error {
			if err != nil || entry.IsDir() {
				return err
			}
			rel, err := filepath.Rel(dir, full)
			if err != nil {
				return err
			}
			rel = filepath.ToSlash(rel)
			extension := strings.ToLower(path.Ext(rel))
			if extension != ".yaml" && extension != ".yml" {
				return nil
			}
			files++
			if !gap2331EarlierRecognizes(rel) {
				t.Errorf("%s pack: the 1.0.10 loader refuses %s (inventory_unexpected)", tier, rel)
				return nil
			}
			if path.Dir(rel) != "rules" || rel == "rules/local-patterns.yaml" {
				return nil
			}
			data, err := os.ReadFile(full)
			if err != nil {
				return err
			}
			var doc map[string]any
			if err := yaml.Unmarshal(data, &doc); err != nil {
				t.Errorf("%s pack: %s: %v", tier, rel, err)
				return nil
			}
			for key := range doc {
				if !slices.Contains(gap2331EarlierRulesFileKeys, key) {
					t.Errorf("%s pack: %s: the 1.0.10 loader does not know the field %s", tier, rel, key)
				}
			}
			rules, _ := doc["rules"].([]any)
			for index, raw := range rules {
				rule, _ := raw.(map[string]any)
				for key := range rule {
					if !slices.Contains(gap2331EarlierRuleKeys, key) {
						t.Errorf("%s pack: %s rule %d (%v): the 1.0.10 loader does not know the field %s", tier, rel, index, rule["id"], key)
					}
				}
			}
			return nil
		})
		if err != nil {
			t.Fatalf("%s pack: %v", tier, err)
		}
		if files == 0 {
			t.Fatalf("%s pack: no YAML files under %s", tier, dir)
		}
		if _, err := LoadRulePack(dir); err != nil {
			t.Fatalf("%s pack: %v", tier, err)
		}
	}
}
