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
	"path"
	"regexp"
	"slices"
	"strings"
	"sync"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"

	"gopkg.in/yaml.v3"

	"github.com/defenseclaw/defenseclaw/internal/lazyregexp"
	policyassets "github.com/defenseclaw/defenseclaw/policies"
)

// Corrective steering is advice a block answer carries: why the agent was
// stopped and the approved way to finish its task. An entry never changes
// a verdict.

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
	// Note is the entry's line in the session note; empty uses Instead.
	Note string `yaml:"note,omitempty" json:"note,omitempty"`
	// Preventive marks an entry the session note carries. One without a
	// finding_pattern is advice only: the note line is all it does.
	Preventive bool `yaml:"preventive,omitempty" json:"preventive,omitempty"`
	// turnsOffNothing marks an opt-out composeSteering kept because no entry
	// has its ID, so that the index reports it.
	turnsOffNothing bool
	// position is the entry's place in the list it was written in, a pack
	// file's or one layer's.
	position                  int
	defaultPasswdAccountMatch bool
	// customPack marks an entry of a custom pack's own steering.yaml.
	customPack bool
	// A bundled alternative for a tool that already ran. A nil value uses
	// Instead. An empty alternative was rejected by the text checks.
	insteadAfterTool *string
}

// InsteadAfterTool returns the guidance for a block after the tool ran.
func (e SteeringEntry) InsteadAfterTool() string {
	if e.insteadAfterTool != nil {
		return *e.insteadAfterTool
	}
	return e.Instead
}

// SteeringSource is where a block that carries no rule ID comes from.
type SteeringSource string

// The sources whose blocks carry source steering. A source whose block text
// already gives a next step (install window, session-start gate, connector
// not started, MCP admission pending) has none.
const (
	SourceBlockList           SteeringSource = "block_list"
	SourceMCPAdmission        SteeringSource = "mcp_admission"
	SourceAssetPolicy         SteeringSource = "asset_policy"
	SourceEmergencyStop       SteeringSource = "emergency_stop"
	SourceOversize            SteeringSource = "oversize"
	SourceMalformed           SteeringSource = "malformed"
	SourceEvaluationFault     SteeringSource = "evaluation_fault"
	SourceJudgeUnavailable    SteeringSource = "judge_unavailable"
	SourceApprovalUnavailable SteeringSource = "approval_unavailable"
	SourceCascadeReview       SteeringSource = "cascade_review"
	SourceProxyUninspectable  SteeringSource = "proxy_uninspectable"
	SourceProxyRefusedHistory SteeringSource = "proxy_refused_history"
)

var steeringSources = []SteeringSource{
	SourceBlockList, SourceMCPAdmission, SourceAssetPolicy, SourceEmergencyStop, SourceOversize, SourceMalformed,
	SourceEvaluationFault, SourceJudgeUnavailable, SourceApprovalUnavailable, SourceCascadeReview, SourceProxyUninspectable,
	SourceProxyRefusedHistory,
}

// SourceSteering is the steering of a block that carries no rule ID.
type SourceSteering struct {
	Source  SteeringSource `yaml:"source" json:"source"`
	Why     string         `yaml:"why" json:"why"`
	Instead string         `yaml:"instead" json:"instead"`
	// TaskContinues false marks a block that ends the task (an emergency
	// stop), so the answer does not say that only this action was blocked.
	TaskContinues *bool `yaml:"task_continues,omitempty" json:"task_continues,omitempty"`
}

// Continues reports whether the task may go on after this source's block.
func (s SourceSteering) Continues() bool {
	return s.TaskContinues == nil || *s.TaskContinues
}

// SteeringConfig is defaults/steering.yaml, or a custom pack's steering.yaml,
// which replaces it whole.
type SteeringConfig struct {
	Version int              `yaml:"version,omitempty" json:"version,omitempty"`
	Entries []SteeringEntry  `yaml:"steering,omitempty" json:"steering,omitempty"`
	Sources []SourceSteering `yaml:"source_steering,omitempty" json:"source_steering,omitempty"`
	// turnedOffWhy is the Why each entry had when a config layer turned it off.
	turnedOffWhy map[string]string
}

// SteeringFile is the steering component of a pack. Releases before 1.0.15
// refuse a custom pack that holds it: a downgrade to one stops, and one that a
// rollback starts loads a built-in pack instead.
const SteeringFile = "steering.yaml"

// decodeSteeringFile reads a custom pack's steering.yaml. A file that cannot
// be used leaves the pack without steering of its own, so only the config
// layers steer, and is reported as steering_invalid; it never fails the
// pack, since a failed custom pack falls back to a built-in one.
func decodeSteeringFile(data []byte) (*SteeringConfig, string) {
	var cfg SteeringConfig
	if err := decodeStrictYAML(data, SteeringFile, &cfg); err != nil {
		return nil, "the pack's steering.yaml does not match the steering schema"
	}
	if cfg.Version != 1 {
		return nil, "the pack's steering.yaml must declare version: 1"
	}
	for i := range cfg.Entries {
		cfg.Entries[i].position = i
		cfg.Entries[i].customPack = true
	}
	return &cfg, ""
}

// The fixed lines of the session note: its header, the footer of the lines
// of entries with a finding_pattern, and the footer of advice lines, which
// no rule backs, so "the block stays active" would be false under them.
const (
	SessionNoteHeader       = "DefenseClaw policy for this session:"
	SessionNoteFooter       = "If DefenseClaw stops an action, follow its Instead and do not retry or test it. The block stays active."
	SessionNoteAdviceFooter = "Please follow these."
	// SessionNoteMaxBytes caps the note at about 400 tokens. A line that would
	// pass it is left out.
	SessionNoteMaxBytes = 1600
)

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

// SteeringIssue is an entry or source the index left out. Reason is fixed
// text and rule IDs, never the entry's own text or pattern; ID and Source
// are empty when the id or source itself failed. Index is the place, from 0,
// in the list the entry or source was written in, -1 for the whole file.
type SteeringIssue struct {
	Index  int
	ID     string
	Source SteeringSource
	Reason string
	// NoteOnly marks an entry the index keeps: only its session note line is
	// left out.
	NoteOnly bool
}

func (i SteeringIssue) String() string {
	return SteeringInvalid + " " + i.Subject() + ": " + i.Reason
}

// Subject names what was left out: the entry's ID, else its source, else
// its position.
func (i SteeringIssue) Subject() string {
	switch {
	case i.ID != "":
		return i.ID
	case i.Source != "":
		return "source " + string(i.Source)
	case i.Index < 0:
		return "steering"
	}
	return fmt.Sprintf("entry %d", i.Index)
}

// SteeringIndex is a pack's steering entries, checked and compiled once.
type SteeringIndex struct {
	entries []steeringMatcher
	sources map[SteeringSource]SourceSteering
	note    string
	noteIDs []string
	// turnedOffWhy is SteeringConfig.turnedOffWhy, for List.
	turnedOffWhy map[string]string
	// Invalid lists what was left out: a steering.yaml that cannot be used,
	// then entries in order, then session note lines, then sources.
	Invalid  []SteeringIssue
	reported sync.Once
	echoOnce sync.Once
	echo     []string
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

// Place is the place in the index of the entry that steers ruleID, the first
// whose finding_pattern matches it, or the number of entries when none does.
func (x *SteeringIndex) Place(ruleID string) int {
	for place, matcher := range x.entries {
		if matcher.pattern != nil && matcher.pattern.MatchString(ruleID) {
			return place
		}
	}
	return len(x.entries)
}

// PasswdAccountWritePlace selects the built-in advice for an account record
// write. A custom entry for PATH-ETC-PASSWD keeps its existing match.
func (x *SteeringIndex) PasswdAccountWritePlace() int {
	place := x.Place("PATH-ETC-PASSWD")
	if place == len(x.entries) || !x.entries[place].entry.defaultPasswdAccountMatch {
		return place
	}
	for i, matcher := range x.entries {
		if matcher.entry.ID == "STEER-PERSISTENCE" && matcher.entry.defaultPasswdAccountMatch {
			return i
		}
	}
	return len(x.entries)
}

// Corrective returns the entries a block by ruleIDs carries: for each rule ID
// in order, the entry that steers it (Place), each entry once.
func (x *SteeringIndex) Corrective(ruleIDs []string) []SteeringEntry {
	if x == nil {
		return nil
	}
	places := make([]int, 0, len(ruleIDs))
	for _, ruleID := range ruleIDs {
		places = append(places, x.Place(ruleID))
	}
	return x.CorrectiveAt(places)
}

// CorrectiveAt returns the entries at places, in order and at most once each.
func (x *SteeringIndex) CorrectiveAt(places []int) []SteeringEntry {
	var out []SteeringEntry
	used := make(map[int]bool)
	for _, place := range places {
		if place >= 0 && place < len(x.entries) && !used[place] {
			used[place] = true
			out = append(out, x.entries[place].entry)
		}
	}
	return out
}

// Source returns the steering of a block from source, if the index has it.
func (x *SteeringIndex) Source(source SteeringSource) (SourceSteering, bool) {
	if x == nil {
		return SourceSteering{}, false
	}
	steering, ok := x.sources[source]
	return steering, ok
}

// SessionNote is the note a session may get before any block: the header;
// the line of each preventive entry with a finding_pattern, then the footer;
// the line of each entry without one, then the advice footer. Lines keep
// index order, within SessionNoteMaxBytes (renderSessionNote). It is empty
// when no entry is preventive.
func (x *SteeringIndex) SessionNote() string {
	if x == nil {
		return ""
	}
	return x.note
}

// SessionNoteIDs returns the IDs of the entries whose lines the session note
// carries, in index order.
func (x *SteeringIndex) SessionNoteIDs() []string {
	if x == nil {
		return nil
	}
	return slices.Clone(x.noteIDs)
}

// EchoTexts returns all text an answer or note of the index can carry, in
// each of its EchoForms, longest first, for echo stripping. It is built once.
func (x *SteeringIndex) EchoTexts() []string {
	if x == nil {
		return nil
	}
	x.echoOnce.Do(func() {
		var texts []string
		for _, matcher := range x.entries {
			if matcher.pattern == nil && !slices.Contains(x.noteIDs, matcher.entry.ID) {
				continue // advice the note left out for size is sent to no agent
			}
			texts = append(texts, matcher.entry.Instead, matcher.entry.Why, matcher.entry.Note)
			if matcher.entry.insteadAfterTool != nil {
				texts = append(texts, *matcher.entry.insteadAfterTool)
			}
		}
		for _, source := range x.sources {
			texts = append(texts, source.Instead, source.Why)
		}
		if x.note != "" {
			// The whole note first: line by line, its "- " bullets would stay.
			texts = append(texts, x.note, SessionNoteHeader, SessionNoteFooter, SessionNoteAdviceFooter)
		}
		x.echo = EchoForms(texts)
	})
	return x.echo
}

// EchoForms returns texts as written and as each is written inside a JSON
// string, where tool-call arguments and tool results carry it: with quotes,
// backslashes and line feeds (only the session note has them) escaped, as
// every encoder writes them; also with <, > and
// & escaped, as Go's encoding/json does; also with every non-ASCII rune
// escaped, as Python's json.dumps does by default. The checks leave a text
// nothing else an encoder escapes. Longest first, empty texts dropped.
func EchoForms(texts []string) []string {
	var out []string
	for _, text := range texts {
		if text == "" {
			continue
		}
		out = append(out, text,
			jsonStringBody(text, func(rune) bool { return false }),
			jsonStringBody(text, func(r rune) bool { return r == '<' || r == '>' || r == '&' }),
			jsonStringBody(text, func(r rune) bool { return r > unicode.MaxASCII }))
	}
	slices.SortFunc(out, func(a, b string) int { return cmp.Or(len(b)-len(a), strings.Compare(a, b)) })
	return slices.Compact(out)
}

// jsonStringBody is text inside a JSON string, quotes excluded, with the
// runes escape selects written as \u escapes.
func jsonStringBody(text string, escape func(rune) bool) string {
	var b strings.Builder
	for _, r := range text {
		switch {
		case r == '"' || r == '\\':
			b.WriteByte('\\')
			b.WriteRune(r)
		case r == '\n':
			b.WriteString(`\n`)
		case escape(r):
			for _, unit := range utf16.Encode([]rune{r}) {
				fmt.Fprintf(&b, `\u%04x`, unit)
			}
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

func compileSteeringIndex(rp *RulePack) *SteeringIndex {
	index := &SteeringIndex{}
	if rp.steeringFileIssue != "" {
		index.Invalid = append(index.Invalid, SteeringIssue{Index: -1, Reason: rp.steeringFileIssue})
	}
	if rp.Steering == nil {
		return index
	}
	index.turnedOffWhy = rp.Steering.turnedOffWhy
	if len(rp.Steering.Entries) == 0 && len(rp.Steering.Sources) == 0 {
		return index
	}
	lint := rp.steeringLint
	if lint == nil {
		lint = &steeringLint{}
	}
	if err := lint.load(rp); err != nil {
		index.Invalid = append(index.Invalid, SteeringIssue{Index: -1, Reason: "the default rules to check steering text against cannot be read"})
		return index
	}
	seen := make(map[string]bool, len(rp.Steering.Entries))
	var lines []sessionNoteLine
	for _, entry := range rp.Steering.Entries {
		entry.Instead = strings.TrimSpace(entry.Instead)
		entry.Why = strings.TrimSpace(entry.Why)
		entry.Note = strings.TrimSpace(entry.Note)
		pattern, reason := checkSteeringEntry(entry, lint)
		if reason == "" && seen[entry.ID] {
			reason = "id repeats an earlier entry"
		}
		if reason != "" {
			issue := SteeringIssue{Index: entry.position, Reason: reason}
			if steeringIDPattern.MatchString(entry.ID) {
				issue.ID = entry.ID
			}
			index.Invalid = append(index.Invalid, issue)
			continue
		}
		seen[entry.ID] = true
		if entry.insteadAfterTool != nil {
			text := strings.TrimSpace(*entry.insteadAfterTool)
			if reason := checkSteeringTexts(rules, steeringField{"instead after the tool ran", text}); reason != "" {
				index.Invalid = append(index.Invalid, SteeringIssue{Index: entry.position, ID: entry.ID, Reason: reason})
				text = ""
			}
			entry.insteadAfterTool = &text
		}
		index.entries = append(index.entries, steeringMatcher{entry: entry, pattern: pattern})
		if entry.Preventive {
			lines = append(lines, sessionNoteLine{position: entry.position, id: entry.ID, text: "- " + cmp.Or(entry.Note, entry.Instead), advice: pattern == nil})
		}
	}
	var left []sessionNoteLine
	index.note, index.noteIDs, left = renderSessionNote(lines)
	for _, line := range left {
		index.Invalid = append(index.Invalid, SteeringIssue{Index: line.position, ID: line.id, NoteOnly: true,
			Reason: fmt.Sprintf("left out of the session note, which is capped at %d bytes", SessionNoteMaxBytes)})
	}
	for position, source := range rp.Steering.Sources {
		source.Why = strings.TrimSpace(source.Why)
		source.Instead = strings.TrimSpace(source.Instead)
		reason := checkSourceSteering(source, lint)
		if _, repeated := index.sources[source.Source]; reason == "" && repeated {
			reason = "source repeats an earlier entry"
		}
		if reason != "" {
			issue := SteeringIssue{Index: position, Reason: reason}
			if slices.Contains(steeringSources, source.Source) {
				issue.Source = source.Source
			}
			index.Invalid = append(index.Invalid, issue)
			continue
		}
		if index.sources == nil {
			index.sources = make(map[SteeringSource]SourceSteering, len(rp.Steering.Sources))
		}
		index.sources[source.Source] = source
	}
	return index
}

type sessionNoteLine struct {
	position int
	id, text string
	advice   bool
}

// builtinSteeringEntries are the entries of defaults/steering.yaml.
var builtinSteeringEntries = sync.OnceValue(func() []SteeringEntry {
	cfg, err := decodeEmbeddedYAML[SteeringConfig](SteeringFile)
	if err != nil {
		return nil
	}
	return cfg.Entries
})

// renderSessionNote lays out the note (SessionNote) and returns the IDs of
// the lines it kept, in index order, and the lines it left out. A line is
// kept, in order, only while the note stays within SessionNoteMaxBytes.
func renderSessionNote(lines []sessionNoteLine) (string, []string, []sessionNoteLine) {
	var ruledBytes, adviceBytes int
	size := func() int {
		total := len(SessionNoteHeader) + ruledBytes + adviceBytes
		if ruledBytes > 0 {
			total += 1 + len(SessionNoteFooter)
		}
		if adviceBytes > 0 {
			total += 1 + len(SessionNoteAdviceFooter)
		}
		return total
	}
	add := func(line sessionNoteLine, sign int) {
		if line.advice {
			adviceBytes += sign * (1 + len(line.text))
		} else {
			ruledBytes += sign * (1 + len(line.text))
		}
	}
	var left []sessionNoteLine
	var ruled, advice, ids []string
	for _, line := range lines {
		add(line, 1)
		if size() > SessionNoteMaxBytes {
			add(line, -1)
			left = append(left, line)
			continue
		}
		ids = append(ids, line.id)
		if line.advice {
			advice = append(advice, line.text)
		} else {
			ruled = append(ruled, line.text)
		}
	}
	if len(ids) == 0 {
		return "", nil, left
	}
	note := []string{SessionNoteHeader}
	if len(ruled) > 0 {
		note = append(append(note, ruled...), SessionNoteFooter)
	}
	if len(advice) > 0 {
		note = append(append(note, advice...), SessionNoteAdviceFooter)
	}
	return strings.Join(note, "\n"), ids, left
}

func checkSourceSteering(source SourceSteering, lint *steeringLint) string {
	if !slices.Contains(steeringSources, source.Source) {
		return "source is not one DefenseClaw steers"
	}
	if source.Why == "" || source.Instead == "" {
		return "why and instead are required"
	}
	return checkSteeringTexts(lint, steeringField{"why", source.Why}, steeringField{"instead", source.Instead})
}

type steeringField struct{ name, text string }

// checkSteeringTexts checks each non-empty field and that it matches no rule.
func checkSteeringTexts(lint *steeringLint, fields ...steeringField) string {
	for _, field := range fields {
		if field.text == "" {
			continue
		}
		if reason := checkSteeringText(field.name, field.text); reason != "" {
			return reason
		}
		if id := lint.match(field.text); id != "" {
			return field.name + " matches rule " + id
		}
	}
	return ""
}

// CheckSteeringID is why the index leaves out an entry with id, "" when it does
// not.
func CheckSteeringID(id string) string {
	if !steeringIDPattern.MatchString(id) {
		return "id must be 1 to 64 upper-case letters, digits, '_', '.' or '-', starting with a letter or digit"
	}
	return ""
}

func checkSteeringEntry(entry SteeringEntry, lint *steeringLint) (*regexp.Regexp, string) {
	if reason := CheckSteeringID(entry.ID); reason != "" {
		return nil, reason
	}
	if entry.turnsOffNothing {
		return nil, "it has no instead, and no entry has this id to turn off"
	}
	if entry.Instead == "" {
		return nil, "instead is required"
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
	if reason := checkSteeringTexts(lint,
		steeringField{"instead", entry.Instead}, steeringField{"why", entry.Why}, steeringField{"note", entry.Note}); reason != "" {
		return nil, reason
	}
	return pattern, ""
}

func checkSteeringText(field, text string) string {
	if !utf8.ValidString(text) {
		return field + " is not valid UTF-8"
	}
	for _, r := range text {
		if unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp) {
			return field + " contains a control, format or line separator character"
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

// steeringLint is the rules steering text must not match, and the answer for
// each text so far. Packs composed without a change to the rules share it, so
// a gateway or report with many scopes checks each text once.
type steeringLint struct {
	once  sync.Once
	err   error
	rules []steeringLintRule
	// matched is the ID of the first rule each text matches, "" for none.
	matched sync.Map
}

func (l *steeringLint) load(rp *RulePack) error {
	l.once.Do(func() { l.rules, l.err = rp.steeringLintRules() })
	return l.err
}

func (l *steeringLint) match(text string) string {
	if l == nil {
		return ""
	}
	if id, ok := l.matched.Load(text); ok {
		return id.(string)
	}
	id := ""
	if at := slices.IndexFunc(l.rules, func(rule steeringLintRule) bool { return rule.pattern.MatchString(text) }); at >= 0 {
		id = l.rules[at].id
	}
	l.matched.Store(text, id)
	return id
}

// steeringLintRules are the pattern rules of the pack and of the default
// pack the gateway compiles in, enabled or not, so an entry stays valid
// whichever pack and scope enable a rule.
func (rp *RulePack) steeringLintRules() ([]steeringLintRule, error) {
	compiled, err := defaultSteeringLintRules()
	if err != nil {
		return nil, err
	}
	var out []steeringLintRule
	for _, file := range rp.RuleFiles {
		if file != nil {
			out = appendSteeringLintRules(out, file.Rules, rp.ValidatedPattern)
		}
	}
	return append(out, compiled...), nil
}

// defaultSteeringLintRules are the pattern rules of the embedded default
// pack, the catalog the gateway compiles in.
var defaultSteeringLintRules = sync.OnceValues(func() ([]steeringLintRule, error) {
	files, err := policyassets.Files()
	if err != nil {
		return nil, err
	}
	var out []steeringLintRule
	for _, file := range files {
		if path.Dir(file.Path) != "guardrail/default/rules" || path.Ext(file.Path) != ".yaml" {
			continue
		}
		var rules RulesFileYAML
		if err := yaml.Unmarshal(file.Data, &rules); err != nil {
			return nil, fmt.Errorf("default rule file %s: %w", file.Path, err)
		}
		out = appendSteeringLintRules(out, rules.Rules, nil)
	}
	return out, nil
})

// appendSteeringLintRules appends the rules that have a pattern, compiled by
// validated when it has them.
func appendSteeringLintRules(out []steeringLintRule, rules []RuleDefYAML, validated func(string) *regexp.Regexp) []steeringLintRule {
	for _, rule := range rules {
		if strings.TrimSpace(rule.Pattern) == "" {
			continue
		}
		var pattern *regexp.Regexp
		if validated != nil {
			pattern = validated(rule.Pattern)
		}
		if pattern == nil {
			compiled, err := regexp.Compile(rule.Pattern)
			if err != nil {
				continue
			}
			pattern = compiled
		}
		out = append(out, steeringLintRule{id: rule.ID, pattern: pattern})
	}
	return out
}

// composeSteering lays each layer's steering over the pack's, narrowest
// first: a layer's entries go ahead of everything before them, one with an
// existing ID replaces that entry (keeping its finding_pattern when it names
// none, and its session-note line, now with the layer's instead), and one
// with an empty instead turns that ID off, also when it is of the same layer.
// An entry after it, in that layer or a narrower one, turns the ID back on.
// An opt-out stays, for the index to report, when its ID is malformed or
// names neither an entry of the pack or a layer nor a built-in one, which a
// custom pack may have replaced. Source steering comes from the pack only.
func composeSteering(base *SteeringConfig, layers []Customization) *SteeringConfig {
	out := &SteeringConfig{Version: 1, turnedOffWhy: map[string]string{}}
	if base != nil {
		out.Entries = slices.Clone(base.Entries)
		out.Sources = base.Sources
	}
	// known is the last entry each ID had. It outlives an opt-out, so a
	// narrower layer can turn the entry back on.
	known := make(map[string]SteeringEntry, len(out.Entries))
	for _, entry := range slices.Backward(out.Entries) {
		known[entry.ID] = entry
	}
	var optOuts []SteeringEntry
	for _, layer := range layers {
		if len(layer.Steering) == 0 {
			continue
		}
		front := make([]SteeringEntry, 0, len(layer.Steering))
		replaced := make(map[string]bool, len(layer.Steering))
		for position, entry := range layer.Steering {
			entry.position = position
			replaced[entry.ID] = true
			sameID := func(e SteeringEntry) bool { return e.ID == entry.ID }
			if strings.TrimSpace(entry.Instead) == "" && steeringIDPattern.MatchString(entry.ID) {
				front = slices.DeleteFunc(front, sameID)
				optOuts = append(optOuts, entry)
				out.turnedOffWhy[entry.ID] = strings.TrimSpace(known[entry.ID].Why)
				continue
			}
			if entry.ID == "STEER-PERSISTENCE" && entry.FindingPattern == "" {
				entry.defaultPasswdAccountMatch = known[entry.ID].defaultPasswdAccountMatch
			}
			entry.FindingPattern = cmp.Or(entry.FindingPattern, known[entry.ID].FindingPattern)
			entry.Preventive = entry.Preventive || known[entry.ID].Preventive
			if !slices.ContainsFunc(front, sameID) {
				known[entry.ID] = entry
			}
			front = append(front, entry)
		}
		kept := slices.DeleteFunc(out.Entries, func(e SteeringEntry) bool { return replaced[e.ID] })
		out.Entries = append(front, kept...)
	}
	if base == nil {
		// An opt-out may name an entry of the pack's steering.yaml, which
		// cannot be used.
		return out
	}
	for _, entry := range builtinSteeringEntries() {
		known[entry.ID] = entry
	}
	for _, entry := range optOuts {
		if _, ok := known[entry.ID]; !ok {
			known[entry.ID] = entry
			entry.turnsOffNothing = true
			out.Entries = append(out.Entries, entry)
		}
	}
	return out
}
