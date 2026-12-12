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

package rulepackcheck

import (
	"errors"
	"fmt"
	"math"
	"path"
	"path/filepath"
	"regexp"
	"regexp/syntax"
	"sort"
	"strings"

	"github.com/defenseclaw/defenseclaw/internal/lazyregexp"
)

var (
	ruleKeyWord       = lazyregexp.New(`^[a-z0-9]{1,48}$`)
	safeRuleIDPattern = lazyregexp.New(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$`)
)

func validateRuleFiles(files []*rulesFileYAML) error {
	seenCategories := make(map[string]string, len(files))
	seenIDs := make(map[string]struct{})
	totalRules := 0
	semanticRules := 0
	var semanticCost uint64
	for fileIndex, ruleFile := range files {
		rel := ruleFileValidationPath(ruleFile, fileIndex)
		if ruleFile == nil {
			return rulePackErr(rel, "validation", "rule file must not be null")
		}
		if ruleFile.Version != 1 {
			return rulePackErr(rel, "version", "version must be 1")
		}
		category := strings.TrimSpace(ruleFile.Category)
		if category == "" {
			return rulePackErr(rel, "validation", "category must not be blank")
		}
		if first, exists := seenCategories[category]; exists {
			return rulePackErr(rel, "duplicate_category", fmt.Sprintf("category repeats %s; categories must be "+
				"unique: move the rules of %s into %s and delete %s", first, rel, first, rel))
		}
		seenCategories[category] = rel
		if len(ruleFile.Rules) > maxRulesPerFile {
			return rulePackErr(rel, "rule_count_limit", "rule file contains too many rules")
		}
		totalRules += len(ruleFile.Rules)
		if totalRules > maxRulePackRules {
			return rulePackErr(".", "rule_count_limit", "rule pack contains too many rules")
		}

		enabled := 0
		for ruleIndex := range ruleFile.Rules {
			rule := &ruleFile.Rules[ruleIndex]
			ruleID := strings.TrimSpace(rule.ID)
			if ruleID == "" {
				return rulePackErr(rel, "validation", fmt.Sprintf("rule %d id must not be blank", ruleIndex))
			}
			if _, exists := seenIDs[ruleID]; exists {
				return rulePackErr(rel, "duplicate_rule_id", fmt.Sprintf("rule %d id duplicates another rule", ruleIndex))
			}
			seenIDs[ruleID] = struct{}{}
			if err := validateRequiredRegex(rel, ruleFieldLabel(ruleIndex, ruleID)+" pattern", rule.Pattern); err != nil {
				return err
			}
			hasExpression := rule.Expression != "" || (rule.decoded && rule.expressionSet)
			if hasExpression && strings.TrimSpace(rule.Expression) == "" {
				return rulePackErr(rel, "validation", fmt.Sprintf("rule %d expression must not be blank", ruleIndex))
			}
			if hasExpression && strings.TrimSpace(rule.Expression) != rule.Expression {
				return rulePackErr(rel, "validation", fmt.Sprintf("rule %d expression must not have surrounding whitespace", ruleIndex))
			}
			if hasExpression {
				semanticRules++
				if semanticRules > MaxCatalogRules {
					return rulePackErr(".", "semantic_rule_count_limit", fmt.Sprintf(
						"the rule catalog has %d rules with an expression, more than the limit of %d "+
							"(rules that guardrail.rules protections add count too); disable or remove rules or "+
							"protections, or split the rules across packs",
						countSemanticRules(files), MaxCatalogRules))
				}
				cost, code := CheckSemanticExpression(rule.Expression)
				if code != CompileOK {
					return rulePackErr(rel, "semantic_"+string(code), semanticCompileReason(ruleFieldLabel(ruleIndex, ruleID), code))
				}
				if rule.Enabled == nil || *rule.Enabled {
					semanticCost = satAdd(semanticCost, cost)
					if semanticCost > MaxEnabledCatalogStaticCost {
						return rulePackErr(rel, "semantic_catalog_cost_limit", fmt.Sprintf(
							"enabled semantic rules exceed the catalog cost limit of %d (rule %d brings the estimated total to %d); "+
								"disable or simplify semantic rules, or split them across packs",
							MaxEnabledCatalogStaticCost, ruleIndex, semanticCost))
					}
				}
			}
			if strings.TrimSpace(rule.Title) == "" {
				return rulePackErr(rel, "validation", fmt.Sprintf("rule %d title must not be blank", ruleIndex))
			}
			if !validSeverity(rule.Severity) {
				return rulePackErr(rel, "severity", fmt.Sprintf("rule %d severity must be LOW, MEDIUM, HIGH, or CRITICAL", ruleIndex))
			}
			if rule.decoded && !rule.confidenceSet {
				return rulePackErr(rel, "validation", fmt.Sprintf("rule %d confidence is required", ruleIndex))
			}
			if math.IsNaN(rule.Confidence) || math.IsInf(rule.Confidence, 0) ||
				rule.Confidence < 0 || rule.Confidence > 1 {
				return rulePackErr(rel, "confidence", fmt.Sprintf("rule %d confidence must be finite and between 0 and 1", ruleIndex))
			}
			if len(rule.Tags) == 0 {
				return rulePackErr(rel, "validation", fmt.Sprintf("rule %d tags must not be empty", ruleIndex))
			}
			if err := validateRuleKeys(rel, ruleIndex, ruleID, rule.Keys); err != nil {
				return err
			}
			seenTags := make(map[string]struct{}, len(rule.Tags))
			for tagIndex, tag := range rule.Tags {
				tag = strings.TrimSpace(tag)
				if tag == "" {
					return rulePackErr(rel, "validation", fmt.Sprintf("rule %d tag %d must not be blank", ruleIndex, tagIndex))
				}
				if _, exists := seenTags[tag]; exists {
					return rulePackErr(rel, "validation", fmt.Sprintf("rule %d tags must be unique", ruleIndex))
				}
				seenTags[tag] = struct{}{}
			}
			if rule.Enabled == nil || *rule.Enabled {
				enabled++
			}
		}
		if enabled == 0 {
			return rulePackErr(rel, "empty_category", "category must contain at least one enabled rule")
		}
	}
	return nil
}

func countSemanticRules(files []*rulesFileYAML) int {
	count := 0
	for _, ruleFile := range files {
		if ruleFile == nil {
			continue
		}
		for _, rule := range ruleFile.Rules {
			if rule.Expression != "" || (rule.decoded && rule.expressionSet) {
				count++
			}
		}
	}
	return count
}

func validateRuleKeys(rel string, ruleIndex int, ruleID string, keys *ruleKeysYAML) error {
	if keys == nil {
		return nil
	}
	if ruleID != SecretAssignmentRuleID {
		return rulePackErr(rel, "validation", fmt.Sprintf("rule %d keys is read only by rule %s", ruleIndex, SecretAssignmentRuleID))
	}
	if len(keys.Words) == 0 && len(keys.Prefixes) == 0 && len(keys.Suffixes) == 0 {
		return rulePackErr(rel, "validation", fmt.Sprintf("rule %d keys names no words, prefixes or suffixes", ruleIndex))
	}
	for _, list := range []struct {
		name  string
		words []string
	}{{"words", keys.Words}, {"prefixes", keys.Prefixes}, {"suffixes", keys.Suffixes}} {
		if len(list.words) > maxRuleKeyWords {
			return rulePackErr(rel, "validation", fmt.Sprintf("rule %d keys %s has more than %d entries", ruleIndex, list.name, maxRuleKeyWords))
		}
		seen := make(map[string]struct{}, len(list.words))
		for wordIndex, word := range list.words {
			if !ruleKeyWord.MatchString(word) {
				return rulePackErr(rel, "validation", fmt.Sprintf("rule %d keys %s entry %d must be 1 to 48 lower case letters or digits", ruleIndex, list.name, wordIndex))
			}
			if _, exists := seen[word]; exists {
				return rulePackErr(rel, "validation", fmt.Sprintf("rule %d keys %s entries must be unique", ruleIndex, list.name))
			}
			seen[word] = struct{}{}
		}
	}
	return nil
}

func validateJudges(overrides map[string]*judgeYAML) error {
	if len(overrides) == 0 {
		return nil
	}
	seenFindingIDs := make(map[string]struct{})
	totalCategories := 0
	for _, name := range knownJudgeNames {
		if _, overridden := overrides[name]; !overridden {
			for _, id := range defaultJudgeFindingIDs[name] {
				seenFindingIDs[id] = struct{}{}
				totalCategories++
			}
		}
	}
	for _, name := range knownJudgeNames {
		judge, ok := overrides[name]
		if !ok {
			continue
		}
		rel := path.Join("judge", name+".yaml")
		if judge == nil {
			return rulePackErr(rel, "validation", "judge configuration must not be null")
		}
		if judge.Version != 1 {
			return rulePackErr(rel, "version", "version must be 1")
		}
		if judge.decoded && !judge.enabledSet {
			return rulePackErr(rel, "validation", "enabled is required")
		}
		if strings.TrimSpace(judge.Name) == "" || judge.Name != name {
			return rulePackErr(rel, "validation", "judge name must match its component name")
		}
		if strings.TrimSpace(judge.SystemPrompt) == "" {
			return rulePackErr(rel, "validation", "system_prompt must not be blank")
		}
		if len(judge.Categories) == 0 {
			return rulePackErr(rel, "validation", "categories must not be empty")
		}
		totalCategories += len(judge.Categories)
		if totalCategories > maxJudgeCategories {
			return rulePackErr("judge", "category_count_limit", "rule pack contains too many judge categories")
		}
		if judge.MinCategoriesForHigh < 0 || judge.MinCategoriesForCritical < 0 {
			return rulePackErr(rel, "validation", "category thresholds must not be negative")
		}
		if judge.MinCategoriesForHigh > len(judge.Categories) ||
			judge.MinCategoriesForCritical > len(judge.Categories) {
			return rulePackErr(rel, "validation", "category threshold exceeds category count")
		}
		if judge.SingleCategoryMaxSev != "" && !validSeverity(judge.SingleCategoryMaxSev) {
			return rulePackErr(rel, "severity", "single_category_max_severity must be LOW, MEDIUM, HIGH, or CRITICAL")
		}

		categoryNames := make([]string, 0, len(judge.Categories))
		for category := range judge.Categories {
			categoryNames = append(categoryNames, category)
		}
		sort.Strings(categoryNames)
		for categoryIndex, categoryName := range categoryNames {
			category := judge.Categories[categoryName]
			if strings.TrimSpace(categoryName) == "" {
				return rulePackErr(rel, "validation", fmt.Sprintf("category %d name must not be blank", categoryIndex))
			}
			findingID := strings.TrimSpace(category.FindingID)
			if findingID == "" {
				return rulePackErr(rel, "validation", fmt.Sprintf("category %d finding_id must not be blank", categoryIndex))
			}
			if _, exists := seenFindingIDs[findingID]; exists {
				return rulePackErr(rel, "duplicate_finding_id", fmt.Sprintf("category %d finding_id duplicates another category", categoryIndex))
			}
			seenFindingIDs[findingID] = struct{}{}
			severities := []string{
				category.Severity,
				category.SeverityDefault,
				category.SeverityPrompt,
				category.SeverityCompletion,
			}
			hasSeverity := false
			for _, severity := range severities {
				if severity == "" {
					continue
				}
				hasSeverity = true
				if !validSeverity(severity) {
					return rulePackErr(rel, "severity", fmt.Sprintf("category %d contains an invalid severity", categoryIndex))
				}
			}
			if !hasSeverity {
				return rulePackErr(rel, "severity", fmt.Sprintf("category %d must define a severity", categoryIndex))
			}
		}
	}
	return nil
}

func validateLocalPatterns(lp *localPatterns) error {
	if lp == nil {
		return nil
	}
	if lp.Version != 1 {
		return rulePackErr("rules/local-patterns.yaml", "version", "version must be 1")
	}
	fields := []struct {
		name    string
		values  []string
		regexes bool
	}{
		{name: "injection", values: lp.Injection},
		{name: "injection_regexes", values: lp.InjectionRegexes, regexes: true},
		{name: "pii_requests", values: lp.PIIRequests},
		{name: "pii_data_regexes", values: lp.PIIDataRegexes, regexes: true},
		{name: "secrets", values: lp.Secrets},
		{name: "exfiltration", values: lp.Exfiltration},
	}
	total := 0
	configuredFields := 0
	for _, field := range fields {
		if field.values != nil {
			configuredFields++
		}
		total += len(field.values)
		if total > maxLocalPatterns {
			return rulePackErr("rules/local-patterns.yaml", "pattern_count_limit", "local pattern set contains too many entries")
		}
		seen := make(map[string]struct{}, len(field.values))
		for index, value := range field.values {
			if strings.TrimSpace(value) == "" {
				return rulePackErr("rules/local-patterns.yaml", "validation", fmt.Sprintf("%s entry %d must not be blank", field.name, index))
			}
			if len(value) > maxRegexBytes {
				return rulePackErr("rules/local-patterns.yaml", "pattern_size_limit", fmt.Sprintf("%s entry %d exceeds 2048 bytes", field.name, index))
			}
			if _, exists := seen[value]; exists {
				return rulePackErr("rules/local-patterns.yaml", "validation", fmt.Sprintf("%s entries must be unique", field.name))
			}
			seen[value] = struct{}{}
			if field.regexes {
				if _, err := regexp.Compile(value); err != nil {
					return rulePackErr("rules/local-patterns.yaml", "regex", fmt.Sprintf("%s entry %d is not a valid Go regular expression", field.name, index))
				}
			}
		}
	}
	if configuredFields == 0 {
		return rulePackErr("rules/local-patterns.yaml", "validation", "at least one local pattern family must be configured")
	}
	if configuredFields == len(fields) && total == 0 {
		return rulePackErr("rules/local-patterns.yaml", "validation", "local pattern set must not clear every pattern family")
	}
	return nil
}

func validateSuppressions(cfg *suppressionsConfig) error {
	const rel = "suppressions.yaml"
	if cfg.Version != 1 {
		return rulePackErr(rel, "version", "version must be 1")
	}
	if cfg.decoded &&
		(!cfg.preJudgeStripsSet || !cfg.findingSuppressionsSet || !cfg.toolSuppressionsSet) {
		return rulePackErr(rel, "validation", "all suppression lists are required")
	}
	total := len(cfg.PreJudgeStrips) + len(cfg.FindingSupps) + len(cfg.ToolSuppressions)
	if total > maxSuppressions {
		return rulePackErr(rel, "suppression_count_limit", "configuration contains too many suppressions")
	}
	seenIDs := make(map[string]struct{}, len(cfg.PreJudgeStrips)+len(cfg.FindingSupps))
	for index, suppression := range cfg.PreJudgeStrips {
		suppressionID := strings.TrimSpace(suppression.ID)
		if suppressionID == "" {
			return rulePackErr(rel, "validation", fmt.Sprintf("pre_judge_strip %d id must not be blank", index))
		}
		if _, exists := seenIDs[suppressionID]; exists {
			return rulePackErr(rel, "duplicate_suppression_id", fmt.Sprintf("pre_judge_strip %d id duplicates another suppression", index))
		}
		seenIDs[suppressionID] = struct{}{}
		if err := validateRequiredRegex(rel, fmt.Sprintf("pre_judge_strip %d pattern", index), suppression.Pattern); err != nil {
			return err
		}
		if strings.TrimSpace(suppression.Context) == "" {
			return rulePackErr(rel, "validation", fmt.Sprintf("pre_judge_strip %d context must not be blank", index))
		}
		if len(suppression.AppliesTo) == 0 {
			return rulePackErr(rel, "validation", fmt.Sprintf("pre_judge_strip %d applies_to must not be empty", index))
		}
		seenTargets := make(map[string]struct{}, len(suppression.AppliesTo))
		for appliesIndex, appliesTo := range suppression.AppliesTo {
			if strings.TrimSpace(appliesTo) == "" {
				return rulePackErr(rel, "validation", fmt.Sprintf("pre_judge_strip %d applies_to entry %d must not be blank", index, appliesIndex))
			}
			if !knownJudgeName(appliesTo) {
				return rulePackErr(rel, "validation", fmt.Sprintf("pre_judge_strip %d applies_to entry %d is unsupported", index, appliesIndex))
			}
			if _, exists := seenTargets[appliesTo]; exists {
				return rulePackErr(rel, "validation", fmt.Sprintf("pre_judge_strip %d applies_to entries must be unique", index))
			}
			seenTargets[appliesTo] = struct{}{}
		}
	}
	for index, suppression := range cfg.FindingSupps {
		suppressionID := strings.TrimSpace(suppression.ID)
		if suppressionID == "" {
			return rulePackErr(rel, "validation", fmt.Sprintf("finding_suppression %d id must not be blank", index))
		}
		if _, exists := seenIDs[suppressionID]; exists {
			return rulePackErr(rel, "duplicate_suppression_id", fmt.Sprintf("finding_suppression %d id duplicates another suppression", index))
		}
		seenIDs[suppressionID] = struct{}{}
		if err := validateRequiredRegex(rel, fmt.Sprintf("finding_suppression %d finding_pattern", index), suppression.FindingPattern); err != nil {
			return err
		}
		if err := validateRequiredRegex(rel, fmt.Sprintf("finding_suppression %d entity_pattern", index), suppression.EntityPattern); err != nil {
			return err
		}
		if suppression.Condition != "" &&
			suppression.Condition != "is_epoch" &&
			suppression.Condition != "is_platform_id" {
			return rulePackErr(rel, "validation", fmt.Sprintf("finding_suppression %d condition is unsupported", index))
		}
		if strings.TrimSpace(suppression.Reason) == "" {
			return rulePackErr(rel, "validation", fmt.Sprintf("finding_suppression %d reason must not be blank", index))
		}
	}
	seenToolPatterns := make(map[string]struct{}, len(cfg.ToolSuppressions))
	for index, suppression := range cfg.ToolSuppressions {
		if err := validateRequiredRegex(rel, fmt.Sprintf("tool_suppression %d tool_pattern", index), suppression.ToolPattern); err != nil {
			return err
		}
		if _, exists := seenToolPatterns[suppression.ToolPattern]; exists {
			return rulePackErr(rel, "validation", fmt.Sprintf("tool_suppression %d duplicates another tool pattern", index))
		}
		seenToolPatterns[suppression.ToolPattern] = struct{}{}
		if len(suppression.SuppressFindings) == 0 {
			return rulePackErr(rel, "validation", fmt.Sprintf("tool_suppression %d suppress_findings must not be empty", index))
		}
		seenFindings := make(map[string]struct{}, len(suppression.SuppressFindings))
		for findingIndex, finding := range suppression.SuppressFindings {
			findingID := strings.TrimSpace(finding)
			if findingID == "" {
				return rulePackErr(rel, "validation", fmt.Sprintf("tool_suppression %d suppress_findings entry %d must not be blank", index, findingIndex))
			}
			if _, exists := seenFindings[findingID]; exists {
				return rulePackErr(rel, "validation", fmt.Sprintf("tool_suppression %d suppress_findings entries must be unique", index))
			}
			seenFindings[findingID] = struct{}{}
		}
		if strings.TrimSpace(suppression.Reason) == "" {
			return rulePackErr(rel, "validation", fmt.Sprintf("tool_suppression %d reason must not be blank", index))
		}
	}
	return nil
}

func validateSensitiveTools(cfg *sensitiveToolsConfig) error {
	const rel = "sensitive-tools.yaml"
	if cfg.Version != 1 {
		return rulePackErr(rel, "version", "version must be 1")
	}
	if len(cfg.Tools) == 0 {
		return rulePackErr(rel, "validation", "tools must not be empty")
	}
	if len(cfg.Tools) > maxSensitiveTools {
		return rulePackErr(rel, "tool_count_limit", "configuration contains too many sensitive tools")
	}
	seenNames := make(map[string]struct{}, len(cfg.Tools))
	for index, tool := range cfg.Tools {
		toolName := strings.TrimSpace(tool.Name)
		if toolName == "" {
			return rulePackErr(rel, "validation", fmt.Sprintf("tool %d name must not be blank", index))
		}
		if _, exists := seenNames[toolName]; exists {
			return rulePackErr(rel, "duplicate_tool", fmt.Sprintf("tool %d name duplicates another tool", index))
		}
		if toolName != tool.Name {
			return rulePackErr(rel, "validation", fmt.Sprintf("tool %d name must not contain surrounding whitespace", index))
		}
		seenNames[toolName] = struct{}{}
		if tool.decoded && (!tool.resultInspectionSet || !tool.judgeResultSet) {
			return rulePackErr(rel, "validation", fmt.Sprintf("tool %d inspection booleans are required", index))
		}
		if !tool.ResultInspection && !tool.JudgeResult {
			return rulePackErr(rel, "validation", fmt.Sprintf("tool %d must enable at least one inspection mode", index))
		}
		if tool.JudgeResult && !tool.ResultInspection {
			return rulePackErr(rel, "validation", fmt.Sprintf("tool %d judge_result requires result_inspection", index))
		}
		if tool.MinEntitiesAlert < 0 {
			return rulePackErr(rel, "validation", fmt.Sprintf("tool %d min_entities_for_alert must not be negative", index))
		}
	}
	return nil
}

func validateRequiredRegex(rel, field, pattern string) error {
	if strings.TrimSpace(pattern) == "" {
		return rulePackErr(rel, "validation", field+" must not be blank")
	}
	if len(pattern) > maxRegexBytes {
		return rulePackErr(rel, "pattern_size_limit", field+" exceeds 2048 bytes")
	}
	if _, err := regexp.Compile(pattern); err != nil {
		return rulePackErr(rel, "regex", field+" is not a valid Go regular expression"+regexErrorReason(err))
	}
	return nil
}

func ruleFieldLabel(index int, id string) string {
	if safeRuleIDPattern.MatchString(id) {
		return fmt.Sprintf("rule %s (entry %d)", id, index+1)
	}
	return fmt.Sprintf("rule entry %d", index+1)
}

func regexErrorReason(err error) string {
	var syntaxErr *syntax.Error
	if errors.As(err, &syntaxErr) && syntaxErr.Code != "" {
		return ": " + string(syntaxErr.Code)
	}
	return ""
}

func validSeverity(severity string) bool {
	switch severity {
	case "LOW", "MEDIUM", "HIGH", "CRITICAL":
		return true
	default:
		return false
	}
}

func knownJudgeName(name string) bool {
	for _, known := range knownJudgeNames {
		if name == known {
			return true
		}
	}
	return false
}

func ruleFileValidationPath(ruleFile *rulesFileYAML, index int) string {
	if ruleFile != nil && ruleFile.sourcePath != "" {
		base := filepath.Base(ruleFile.sourcePath)
		if safe := safeInventoryPath(path.Join("rules", base)); safe != "." {
			return safe
		}
	}
	return path.Join("rules", fmt.Sprintf("component-%d.yaml", index))
}
