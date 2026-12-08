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
	"fmt"
	"path"
	"regexp"
	"regexp/syntax"
	"slices"
	"strings"
	"sync"
	"unicode"

	"gopkg.in/yaml.v3"

	policyassets "github.com/defenseclaw/defenseclaw/policies"
)

type shippedRules struct {
	withExpression map[string]map[string]bool
	patternOnly    map[string]map[string]bool
	builtin        map[string]bool
}

var shippedRuleIndex = sync.OnceValues(func() (*shippedRules, error) {
	files, err := policyassets.Files()
	if err != nil {
		return nil, err
	}
	index := &shippedRules{
		withExpression: map[string]map[string]bool{},
		patternOnly:    map[string]map[string]bool{},
		builtin:        map[string]bool{},
	}
	for _, file := range files {
		parts := strings.Split(file.Path, "/")
		if len(parts) != 4 || parts[0] != "guardrail" || parts[2] != "rules" || path.Ext(parts[3]) != ".yaml" {
			continue
		}
		var rules RulesFileYAML
		if err := yaml.Unmarshal(file.Data, &rules); err != nil {
			return nil, fmt.Errorf("shipped rule file %s: %w", file.Path, err)
		}
		for _, rule := range rules.Rules {
			index.builtin[rule.ID] = true
			set := index.patternOnly
			if strings.TrimSpace(rule.Expression) != "" {
				set = index.withExpression
			}
			if set[rules.Category] == nil {
				set[rules.Category] = map[string]bool{}
			}
			set[rules.Category][rule.ID] = true
		}
	}
	return index, nil
})

// ruleGap classifies an enabled rule without an expression. A stale rule is
// a copy of a built-in rule whose shipped definition carries an expression;
// an alert-only rule is a custom rule without an expression.
func (s *shippedRules) ruleGap(category string, rule RuleDefYAML) (stale, alertOnly bool) {
	if strings.TrimSpace(rule.Expression) != "" || (rule.Enabled != nil && !*rule.Enabled) ||
		s.patternOnly[category][rule.ID] {
		return false, false
	}
	if s.withExpression[category][rule.ID] {
		return true, false
	}
	return false, !s.builtin[rule.ID]
}

// ruleGaps counts the pack's stale and alert-only rules.
func (rp *RulePack) ruleGaps() (stale, alertOnly int) {
	index, err := shippedRuleIndex()
	if err != nil || rp == nil {
		return 0, 0
	}
	for _, ruleFile := range rp.RuleFiles {
		if ruleFile == nil {
			continue
		}
		for _, rule := range ruleFile.Rules {
			isStale, isAlertOnly := index.ruleGap(ruleFile.Category, rule)
			if isStale {
				stale++
			}
			if isAlertOnly {
				alertOnly++
			}
		}
	}
	return stale, alertOnly
}

func literalPattern(pattern string) (literal string, before, after bool) {
	re, err := syntax.Parse(pattern, syntax.Perl)
	if err != nil {
		return "", false, false
	}
	parts := []*syntax.Regexp{re}
	if re.Op == syntax.OpConcat {
		parts = re.Sub
	}
	if len(parts) > 1 && parts[0].Op == syntax.OpWordBoundary {
		parts, before = parts[1:], true
	}
	if len(parts) > 1 && parts[len(parts)-1].Op == syntax.OpWordBoundary {
		parts, after = parts[:len(parts)-1], true
	}
	if len(parts) != 1 || parts[0].Op != syntax.OpLiteral || parts[0].Flags&syntax.FoldCase != 0 {
		return "", false, false
	}
	literal = string(parts[0].Rune)
	if literal == "" || len(literal) > 256 || strings.ContainsAny(literal, `\'"`) ||
		strings.ContainsFunc(literal, func(r rune) bool { return unicode.IsSpace(r) || !unicode.IsPrint(r) }) {
		return "", false, false
	}
	return literal, before, after
}

// literalRuleExpression is the expression form derived from a carried literal
// pattern on a custom pack that an earlier 1.0.x upgrade rebased.
func literalRuleExpression(literal string, before, after, full bool) string {
	quoted := "'" + literal + "'"
	if !full {
		return "f.commands.exists(c, " + quoted + " in c.argv)"
	}
	if !before && !after {
		return "f.commands.exists(c, c.argv.exists(a, a.startsWith(" + quoted + ") || a.endsWith(" + quoted + "))) || " +
			"f.paths.exists(p, p.value.contains(" + quoted + ")) || f.network.exists(n, n.host.contains(" + quoted + "))"
	}
	argument := "f.commands.exists(c, " + quoted + " in c.argv)"
	switch {
	case before && !after:
		argument = "f.commands.exists(c, c.argv.exists(a, a.startsWith(" + quoted + ")))"
	case after && !before:
		argument = "f.commands.exists(c, c.argv.exists(a, a.endsWith(" + quoted + ")))"
	}
	word := regexp.QuoteMeta(literal)
	if before {
		word = `\b` + word
	}
	if after {
		word += `\b`
	}
	word = "r'" + word + "'"
	return argument + " || f.paths.exists(p, p.value.matches(" + word + ")) || f.network.exists(n, n.host.matches(" + word + "))"
}

// MigratedLiteralRule reports whether a rule is a marked migrated literal rule
// carrying one of the expressions derived from its literal pattern.
func MigratedLiteralRule(pattern, expression string, marked bool) bool {
	if !marked {
		return false
	}
	literal, before, after := literalPattern(pattern)
	return literal != "" && (expression == literalRuleExpression(literal, before, after, true) ||
		expression == literalRuleExpression(literal, before, after, false))
}

// MarkMigratedLiteralRules returns pack with the rules ids name marked as
// migrated literal rules, when they have an expression derived from their
// literal pattern. A pack the 0.8.x upgrade of 1.0.0 to 1.0.3 rebased has no
// marks; its migration record names its expressed rules
// (config.ExpressedRulePackRules). pack is not changed.
func MarkMigratedLiteralRules(pack *RulePack, ids []string) *RulePack {
	if pack == nil || len(ids) == 0 {
		return pack
	}
	want := make(map[string]bool, len(ids))
	for _, id := range ids {
		want[strings.TrimSpace(id)] = true
	}
	var files []*RulesFileYAML
	for index, file := range pack.RuleFiles {
		if file == nil {
			continue
		}
		var marked *RulesFileYAML
		for ruleIndex, rule := range file.Rules {
			if rule.MigratedLiteral || !want[strings.TrimSpace(rule.ID)] ||
				!MigratedLiteralRule(rule.Pattern, rule.Expression, true) {
				continue
			}
			if marked == nil {
				copied := *file
				copied.Rules = slices.Clone(file.Rules)
				marked = &copied
			}
			marked.Rules[ruleIndex].MigratedLiteral = true
		}
		if marked != nil {
			if files == nil {
				files = slices.Clone(pack.RuleFiles)
			}
			files[index] = marked
		}
	}
	if files == nil {
		return pack
	}
	out := *pack
	out.RuleFiles = files
	return &out
}
