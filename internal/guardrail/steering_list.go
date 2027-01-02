// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package guardrail

import (
	"cmp"
	_ "embed"
	"maps"
	"regexp"
	"slices"
	"strings"
	"sync"

	policyassets "github.com/defenseclaw/defenseclaw/policies"
)

// Where a listed entry of the pack itself comes from. One a config layer set
// comes from the layer's Scope.
const (
	SteeringFromBuiltin    = "built-in"
	SteeringFromCustomPack = "custom-pack"
)

// SteeringLayer is one config layer laid over a pack (composeSteering) and
// the name of the scope that sets it.
type SteeringLayer struct {
	Scope   string
	Entries []SteeringEntry
}

// ListedSteering is one entry of a composed pack as an operator sees it. One
// that is off is the opt-out that turned it off, with the Why it had.
type ListedSteering struct {
	SteeringEntry
	On bool
	// From is the narrowest place that set the entry: SteeringFromBuiltin,
	// SteeringFromCustomPack or a layer's Scope.
	From string
}

// Len is the number of entries the index holds.
func (x *SteeringIndex) Len() int { return len(x.entries) }

// List returns the entries of a pack composed with layers, widest first, in
// the order Corrective tries them. Each entry the layers turn off is at the
// place of its opt-out. An entry the index left out is in Invalid only.
func (x *SteeringIndex) List(layers []SteeringLayer) []ListedSteering {
	type place struct {
		layer, position int
		off             bool
	}
	// last is the narrowest place each ID was set in. The composed list has
	// the narrowest layer first and the pack, layer -1, last.
	last := map[string]place{}
	for layer, l := range layers {
		for position, entry := range l.Entries {
			off := strings.TrimSpace(entry.Instead) == "" && steeringIDPattern.MatchString(entry.ID)
			last[entry.ID] = place{layer, position, off}
		}
	}
	type row struct {
		ListedSteering
		place
	}
	var rows []row
	for _, matcher := range x.entries {
		listed := ListedSteering{SteeringEntry: matcher.entry, On: true, From: SteeringFromBuiltin}
		at := place{layer: -1, position: matcher.entry.position}
		if set, ok := last[matcher.entry.ID]; ok {
			at.layer, listed.From = set.layer, layers[set.layer].Scope
		} else if matcher.entry.customPack {
			listed.From = SteeringFromCustomPack
		}
		rows = append(rows, row{listed, at})
	}
	for id, set := range last {
		turnsOffNothing := slices.ContainsFunc(x.Invalid, func(issue SteeringIssue) bool { return issue.ID == id })
		if set.off && !turnsOffNothing {
			off := SteeringEntry{ID: id, Why: x.turnedOffWhy[id]}
			rows = append(rows, row{ListedSteering{SteeringEntry: off, From: layers[set.layer].Scope}, set})
		}
	}
	slices.SortStableFunc(rows, func(a, b row) int {
		return cmp.Or(b.layer-a.layer, a.position-b.position)
	})
	out := make([]ListedSteering, 0, len(rows))
	for _, r := range rows {
		out = append(out, r.ListedSteering)
	}
	return out
}

// compiledRuleIDList is the rule IDs Go code reports that no built-in preset
// holds. TestCompiledRuleIDsAreListed keeps the file complete.
//
//go:embed compiled_rule_ids.txt
var compiledRuleIDList string

// openRuleIDPrefixes start the rule IDs of lanes whose lists are not closed:
// a judge category or a Cisco AI Defense rule can be new to this build.
var openRuleIDPrefixes = []string{"JUDGE-", "CISCO-", "AID-", "CORR-", "CS-", "mcp-", "effect.protected_target_"}

// builtinRuleIDs are the rule IDs this build ships.
var builtinRuleIDs = sync.OnceValues(func() ([]string, error) {
	ids, err := policyassets.GuardrailRuleIDs()
	return append(ids, strings.Fields(compiledRuleIDList)...), err
})

// RuleIDs returns the IDs of the pack's rules, enabled or not, and of its
// judges' findings.
func (rp *RulePack) RuleIDs() []string {
	var ids []string
	for _, file := range rp.RuleFiles {
		if file == nil {
			continue
		}
		for _, rule := range file.Rules {
			ids = append(ids, rule.ID)
		}
	}
	for _, judge := range rp.JudgeConfigs {
		if judge == nil {
			continue
		}
		for _, category := range judge.Categories {
			ids = append(ids, strings.TrimSpace(category.FindingID))
		}
	}
	return ids
}

// MatchesNoRule reports that no rule can report a finding the entry steers:
// its finding_pattern matches no rule ID of this build and none of own, the
// IDs of the operator's rules, which it asks for only when it needs them. It
// is false whenever that is not certain: own cannot tell (false), or the
// pattern could match a lane whose IDs are open (openRuleIDPrefixes).
func (e SteeringEntry) MatchesNoRule(own func() ([]string, bool)) bool {
	whole, err := regexp.Compile(`\A(?:` + e.FindingPattern + `)\z`)
	if e.FindingPattern == "" || err != nil {
		return false
	}
	prefix, _ := regexp.MustCompile(e.FindingPattern).LiteralPrefix()
	for _, open := range openRuleIDPrefixes {
		if strings.HasPrefix(prefix, open) || strings.HasPrefix(open, prefix) {
			return false
		}
	}
	shipped, err := builtinRuleIDs()
	if err != nil || slices.ContainsFunc(shipped, whole.MatchString) {
		return false
	}
	ids, complete := own()
	return complete && !slices.ContainsFunc(ids, whole.MatchString)
}

// AnsweredEarlier is, by ID, each entry that steers no known rule because an
// earlier entry matches every rule ID it matches (Corrective), with the IDs of
// those entries. The known rules are those of MatchesNoRule. It is nil when
// own cannot tell.
func (x *SteeringIndex) AnsweredEarlier(own func() ([]string, bool)) map[string][]string {
	shipped, err := builtinRuleIDs()
	configured, complete := own()
	if err != nil || !complete {
		return nil
	}
	steers, earlier := map[string]bool{}, map[string][]string{}
	for _, ruleID := range slices.Concat(shipped, configured) {
		first := ""
		for _, matcher := range x.entries {
			id := matcher.entry.ID
			switch {
			case matcher.pattern == nil || !matcher.pattern.MatchString(ruleID):
			case first == "":
				first, steers[id] = id, true
			case !slices.Contains(earlier[id], first):
				earlier[id] = append(earlier[id], first)
			}
		}
	}
	maps.DeleteFunc(earlier, func(id string, _ []string) bool { return steers[id] })
	return earlier
}
