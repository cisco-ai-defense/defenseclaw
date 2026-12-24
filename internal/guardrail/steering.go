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
	"cmp"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"

	"github.com/defenseclaw/defenseclaw/internal/lazyregexp"
)

// Corrective steering is advice a block answer carries: why the agent was
// stopped and the approved way to finish its task. An entry never looks at
// the blocked action, only at the ID of the rule that fired, and never
// changes a verdict.

// SteeringEntry is one entry of defaults/steering.yaml or of a
// guardrail.rules.steering layer.
type SteeringEntry struct {
	ID string `yaml:"id,omitempty" json:"id,omitempty"`
	// FindingPattern is an RE2 pattern matched against the whole rule ID,
	// case-sensitive as in suppressions.yaml: a lower-case exec.* rule needs
	// a lower-case pattern or (?i).
	FindingPattern string `yaml:"finding_pattern,omitempty" json:"finding_pattern,omitempty"`
	// Instead is the approved way to finish the task. A config entry with an
	// empty Instead turns off the entry with its ID.
	Instead string `yaml:"instead,omitempty" json:"instead,omitempty"`
	Why     string `yaml:"why,omitempty" json:"why,omitempty"`
	// Preventive marks an entry a session note may send before any block.
	Preventive bool `yaml:"preventive,omitempty" json:"preventive,omitempty"`
}

// SteeringConfig is defaults/steering.yaml.
type SteeringConfig struct {
	Version int             `yaml:"version,omitempty" json:"version,omitempty"`
	Entries []SteeringEntry `yaml:"steering,omitempty" json:"steering,omitempty"`
}

const (
	// SteeringInvalid is the code of an entry a pack's index leaves out.
	SteeringInvalid = "steering_invalid"
	// MinSteeringTextBytes is the gateway's echo-strip minimum: shorter
	// text could never be stripped from what the agent sends back.
	MinSteeringTextBytes = 16
	// MaxSteeringTextBytes bounds one instead or why.
	MaxSteeringTextBytes = 200
)

var steeringIDPattern = lazyregexp.New(`^[A-Z0-9][A-Z0-9_.-]{0,63}$`)

// SteeringIssue is an entry the index left out. Reason is fixed text and
// rule IDs, never the entry's own text or pattern; ID is empty when the id
// itself failed.
type SteeringIssue struct {
	Index  int
	ID     string
	Reason string
}

func (i SteeringIssue) String() string {
	name := i.ID
	if name == "" {
		name = fmt.Sprintf("entry %d", i.Index)
	}
	return SteeringInvalid + " " + name + ": " + i.Reason
}

// SteeringIndex is a pack's steering entries, checked and compiled once.
type SteeringIndex struct {
	entries []steeringMatcher
	// Invalid lists the entries left out, in entry order.
	Invalid  []SteeringIssue
	reported sync.Once
}

// ReportInvalid passes each Invalid entry to report, the first time it is
// called on the index only.
func (x *SteeringIndex) ReportInvalid(report func(SteeringIssue)) {
	if x == nil {
		return
	}
	x.reported.Do(func() {
		for _, issue := range x.Invalid {
			report(issue)
		}
	})
}

type steeringMatcher struct {
	entry SteeringEntry
	// pattern is nil for a preventive entry without finding_pattern.
	pattern *regexp.Regexp
}

// lazySteeringIndex builds a pack's index on first use, so a gateway with
// steering off never compiles one.
type lazySteeringIndex struct {
	once  sync.Once
	index *SteeringIndex
}

// SteeringIndex returns the pack's steering entries, checked and compiled on
// first use and kept with the pack. An entry that fails a check is left out
// and listed in Invalid; it never fails the pack.
func (rp *RulePack) SteeringIndex() *SteeringIndex {
	if rp == nil {
		return &SteeringIndex{}
	}
	if rp.steeringIndex == nil {
		return compileSteeringIndex(rp)
	}
	rp.steeringIndex.once.Do(func() { rp.steeringIndex.index = compileSteeringIndex(rp) })
	return rp.steeringIndex.index
}

// Corrective returns the entries a block by ruleIDs carries: for each rule ID
// in order, the first entry whose finding_pattern matches it, each entry once.
func (x *SteeringIndex) Corrective(ruleIDs []string) []SteeringEntry {
	if x == nil {
		return nil
	}
	var out []SteeringEntry
	used := make(map[int]bool)
	for _, ruleID := range ruleIDs {
		for position, matcher := range x.entries {
			if matcher.pattern == nil || !matcher.pattern.MatchString(ruleID) {
				continue
			}
			if !used[position] {
				used[position] = true
				out = append(out, matcher.entry)
			}
			break
		}
	}
	return out
}

// Texts returns every instead and why of the index, longest first: the text
// an answer can carry, for echo stripping.
func (x *SteeringIndex) Texts() []string {
	if x == nil {
		return nil
	}
	var out []string
	for _, matcher := range x.entries {
		out = append(out, matcher.entry.Instead)
		if matcher.entry.Why != "" {
			out = append(out, matcher.entry.Why)
		}
	}
	slices.SortFunc(out, func(a, b string) int { return cmp.Or(len(b)-len(a), strings.Compare(a, b)) })
	return slices.Compact(out)
}

func compileSteeringIndex(rp *RulePack) *SteeringIndex {
	index := &SteeringIndex{}
	if rp.Steering == nil || len(rp.Steering.Entries) == 0 {
		return index
	}
	rules := rp.steeringLintRules()
	seen := make(map[string]bool, len(rp.Steering.Entries))
	for position, entry := range rp.Steering.Entries {
		entry.Instead = strings.TrimSpace(entry.Instead)
		entry.Why = strings.TrimSpace(entry.Why)
		pattern, reason := checkSteeringEntry(entry, rules)
		if reason == "" && seen[entry.ID] {
			reason = "id repeats an earlier entry"
		}
		if reason != "" {
			issue := SteeringIssue{Index: position, Reason: reason}
			if steeringIDPattern.MatchString(entry.ID) {
				issue.ID = entry.ID
			}
			index.Invalid = append(index.Invalid, issue)
			continue
		}
		seen[entry.ID] = true
		index.entries = append(index.entries, steeringMatcher{entry: entry, pattern: pattern})
	}
	return index
}

func checkSteeringEntry(entry SteeringEntry, rules []steeringLintRule) (*regexp.Regexp, string) {
	if !steeringIDPattern.MatchString(entry.ID) {
		return nil, "id must be 1 to 64 upper-case letters, digits, '_', '.' or '-', starting with a letter or digit"
	}
	if entry.Instead == "" {
		return nil, "instead is required"
	}
	if reason := checkSteeringText("instead", entry.Instead); reason != "" {
		return nil, reason
	}
	if entry.Why != "" {
		if reason := checkSteeringText("why", entry.Why); reason != "" {
			return nil, reason
		}
	}
	var pattern *regexp.Regexp
	switch {
	case entry.FindingPattern == "" && !entry.Preventive:
		return nil, "finding_pattern is required unless the entry is preventive"
	case len(entry.FindingPattern) > maxRegexBytes:
		return nil, "finding_pattern exceeds 2048 bytes"
	case entry.FindingPattern != "":
		compiled, err := regexp.Compile(`\A(?:` + entry.FindingPattern + `)\z`)
		if err != nil {
			return nil, "finding_pattern is not a valid Go regular expression"
		}
		pattern = compiled
	}
	for _, rule := range rules {
		if rule.pattern.MatchString(entry.Instead) || (entry.Why != "" && rule.pattern.MatchString(entry.Why)) {
			return nil, "its text matches rule " + rule.id + " of the pack"
		}
	}
	return pattern, ""
}

func checkSteeringText(field, text string) string {
	if !utf8.ValidString(text) {
		return field + " is not valid UTF-8"
	}
	for _, r := range text {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return field + " contains a control or format character"
		}
	}
	if len(text) < MinSteeringTextBytes {
		return fmt.Sprintf("%s is shorter than %d bytes, too short to strip from scanned text", field, MinSteeringTextBytes)
	}
	if len(text) > MaxSteeringTextBytes {
		return fmt.Sprintf("%s exceeds %d bytes", field, MaxSteeringTextBytes)
	}
	return ""
}

// steeringLintRule is a pack rule steering text must not match: text that
// tripped a rule would raise a finding wherever the agent repeats it.
type steeringLintRule struct {
	id      string
	pattern *regexp.Regexp
}

// steeringLintRules are the pattern rules of the pack, enabled or not, so an
// entry stays valid whichever scope enables a rule.
func (rp *RulePack) steeringLintRules() []steeringLintRule {
	var out []steeringLintRule
	for _, file := range rp.RuleFiles {
		if file == nil {
			continue
		}
		for _, rule := range file.Rules {
			if strings.TrimSpace(rule.Pattern) == "" {
				continue
			}
			pattern := rp.ValidatedPattern(rule.Pattern)
			if pattern == nil {
				compiled, err := regexp.Compile(rule.Pattern)
				if err != nil {
					continue
				}
				pattern = compiled
			}
			out = append(out, steeringLintRule{id: rule.ID, pattern: pattern})
		}
	}
	return out
}

// composeSteering lays each layer's steering over the pack's, narrowest
// first: a layer's entries go ahead of everything before them, one with an
// existing ID replaces that entry (keeping its finding_pattern when it names
// none), and one with an empty instead turns that ID off.
func composeSteering(base *SteeringConfig, layers []Customization) *SteeringConfig {
	out := &SteeringConfig{Version: 1}
	if base != nil {
		out.Version = base.Version
		out.Entries = slices.Clone(base.Entries)
	}
	for _, layer := range layers {
		if len(layer.Steering) == 0 {
			continue
		}
		front := make([]SteeringEntry, 0, len(layer.Steering))
		replaced := make(map[string]bool, len(layer.Steering))
		for _, entry := range layer.Steering {
			replaced[entry.ID] = true
			if entry.FindingPattern == "" {
				if position := slices.IndexFunc(out.Entries, func(e SteeringEntry) bool { return e.ID == entry.ID }); position >= 0 {
					entry.FindingPattern = out.Entries[position].FindingPattern
				}
			}
			if strings.TrimSpace(entry.Instead) != "" {
				front = append(front, entry)
			}
		}
		kept := slices.DeleteFunc(out.Entries, func(e SteeringEntry) bool { return replaced[e.ID] })
		out.Entries = append(front, kept...)
	}
	return out
}
