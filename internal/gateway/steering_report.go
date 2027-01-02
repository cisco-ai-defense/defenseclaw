// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"cmp"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/gateway/connector"
	"github.com/defenseclaw/defenseclaw/internal/guardrail"
	"github.com/defenseclaw/defenseclaw/internal/scanner"
)

// steeringReportWireVersion is the version of SteeringReport's JSON, which
// `defenseclaw guardrail steer` checks.
const steeringReportWireVersion = 1

// ErrUnknownSteeringScope is a connector or guardrail profile a report was
// asked for that DefenseClaw does not know.
var ErrUnknownSteeringScope = errors.New("unknown steering scope")

// SteeringReport is the steering one scope of a configuration gives, and where
// a narrower scope gets something else.
type SteeringReport struct {
	WireVersion int `json:"wire_version"`
	// SteeredConnectors is empty on a deployment that is never steered
	// (steeringDeployment).
	SteeredConnectors []string              `json:"steered_connectors"`
	Scope             SteeringReportScope   `json:"scope"`
	Scopes            []SteeringScopeState  `json:"scopes"`
	Entries           []SteeringReportEntry `json:"entries"`
	// SessionNote is empty for a connector whose sessions get none
	// (sessionNoteConnectors).
	SessionNote string `json:"session_note"`
	// Invalid is what the gateway leaves out; Warnings are entries it keeps
	// whose text no known rule's block carries.
	Invalid  []SteeringReportIssue   `json:"invalid"`
	Warnings []SteeringReportWarning `json:"warnings"`
}

// SteeringReportScope names a scope; "" is every connector, or no profile.
type SteeringReportScope struct {
	Connector string `json:"connector"`
	Profile   string `json:"profile"`
}

// SteeringScopeState is the switch of one scope.
type SteeringScopeState struct {
	SteeringReportScope
	// Set is the scope's own steering_enabled, nil when it inherits.
	Set *bool `json:"set"`
	// On is what the scope's answers do (steeringOn).
	On bool `json:"on"`
	// Follows is whether turning steering on or off in the report's scope
	// turns it on or off here.
	Follows bool `json:"follows"`
}

// SteeringEntryScope is a scope inside the report's that has another state or
// text of an entry, or that keeps its own when the report's scope changes.
type SteeringEntryScope struct {
	SteeringReportScope
	On bool `json:"on"`
	// Follows is whether turning the entry on or off in the report's scope
	// turns it on or off here.
	Follows bool `json:"follows"`
}

// SteeringReportEntry is one entry of the scope. Of the text of one that is
// off it has only Why, the reason it had, which `guardrail steer add` keeps.
type SteeringReportEntry struct {
	ID             string `json:"id"`
	On             bool   `json:"on"`
	From           string `json:"from"`
	FindingPattern string `json:"finding_pattern"`
	Preventive     bool   `json:"preventive"`
	Why            string `json:"why"`
	Instead        string `json:"instead"`
	// BlockText is what a tool call blocked before it runs is told, NoteText
	// the entry's line in SessionNote.
	BlockText string `json:"block_text"`
	NoteText  string `json:"note_text"`
	// Apart are the scopes inside the report's that the answer for its scope
	// is wrong about, or that a change there does not reach.
	Apart []SteeringEntryScope `json:"apart"`
}

// SteeringReportIssue is an entry the gateway leaves out, of the session note
// only when NoteOnly.
type SteeringReportIssue struct {
	ID       string `json:"id"`
	Reason   string `json:"reason"`
	NoteOnly bool   `json:"note_only"`
}

// SteeringReportWarning is an entry whose text no known rule's block carries.
type SteeringReportWarning struct {
	ID     string `json:"id"`
	Reason string `json:"reason"`
}

// sessionNoteConnectors are the steered connectors whose sessions start with
// the session note, the callers of steeringSessionNote.
var sessionNoteConnectors = map[string]bool{"codex": true, "claudecode": true}

// ReportSteering reports the steering cfg gives connector under profile, from
// the pack the gateway composes for them, with its wording of a block. It
// checks proposed, when set, as if it were saved in that scope. Nothing is
// written.
func ReportSteering(cfg *config.Config, connectorName, profile string, proposed *config.GuardrailSteeringEntry) (*SteeringReport, error) {
	name := config.NormalizeConnectorName(connectorName)
	if name != "" && !connector.IsKnownBuiltinConnector(name) && !cfg.Guardrail.HasConnector(name) &&
		!slices.Contains(profileConnectorNames(cfg), name) {
		return nil, fmt.Errorf("%w: connector %q is not built in or configured", ErrUnknownSteeringScope, connectorName)
	}
	if _, ok := cfg.Guardrail.Profiles[profile]; profile != "" && !ok {
		return nil, fmt.Errorf("%w: guardrail profile %q is not defined", ErrUnknownSteeringScope, profile)
	}
	if proposed != nil {
		saved, err := cfg.WithScopeRules(name, profile, func(rules *config.GuardrailRulesConfig) { rules.SetSteeringEntry(*proposed) })
		if err != nil {
			return nil, err
		}
		cfg = saved
	}
	scope := SteeringReportScope{Connector: name, Profile: profile}
	view := steeringView{cfg: cfg, packs: map[string]map[string]guardrail.SteeringEntry{}, cache: guardrail.NewRulePackCache()}
	if err := view.derive(); err != nil {
		return nil, err
	}
	pack, err := view.pack(scope)
	if err != nil {
		return nil, err
	}
	index := pack.SteeringIndex()
	report := &SteeringReport{
		WireVersion:       steeringReportWireVersion,
		SteeredConnectors: []string{},
		Scope:             scope,
		Entries:           []SteeringReportEntry{},
		Invalid:           []SteeringReportIssue{},
		Warnings:          []SteeringReportWarning{},
	}
	if name == "" || sessionNoteConnectors[name] {
		report.SessionNote = index.SessionNote()
	}
	if steeringDeployment(cfg) {
		report.SteeredConnectors = slices.Sorted(maps.Keys(steeredHookBlocks))
	}
	ownRuleIDs := sync.OnceValues(func() ([]string, bool) { return operatorRuleIDs(view.cache, cfg) })
	answeredEarlier, noted := index.AnsweredEarlier(ownRuleIDs), index.SessionNoteIDs()
	listed := index.List(steeringLayers(view.config(profile), name))
	apart, err := view.compare(report, listed)
	if err != nil {
		return nil, err
	}
	for _, entry := range listed {
		row := SteeringReportEntry{ID: entry.ID, On: entry.On, From: entry.From, FindingPattern: entry.FindingPattern,
			Preventive: entry.Preventive, Why: entry.Why, Instead: entry.Instead, Apart: apart[entry.ID]}
		if entry.On && entry.FindingPattern != "" {
			row.BlockText = steeringWordingFor(steerBlock, []guardrail.SteeringEntry{entry.SteeringEntry}, true).Sentence
		}
		if report.SessionNote != "" && slices.Contains(noted, entry.ID) {
			row.NoteText = cmp.Or(entry.Note, entry.Instead)
		}
		report.Entries = append(report.Entries, row)
		if entry.On && entry.From != guardrail.SteeringFromBuiltin && entry.MatchesNoRule(ownRuleIDs) {
			report.Warnings = append(report.Warnings, SteeringReportWarning{ID: entry.ID, Reason: "finding_pattern matches no rule"})
		}
		if earlier := answeredEarlier[entry.ID]; len(earlier) > 0 {
			report.Warnings = append(report.Warnings, SteeringReportWarning{ID: entry.ID,
				Reason: "every known rule it matches is answered by an earlier entry: " + strings.Join(earlier, ", ")})
		}
	}
	for _, issue := range index.Invalid {
		row := SteeringReportIssue{ID: issue.ID, Reason: issue.Reason, NoteOnly: issue.NoteOnly}
		if row.ID == "" {
			// Without an id the reason says what was left out.
			row.Reason = issue.Subject() + ": " + issue.Reason
		}
		report.Invalid = append(report.Invalid, row)
	}
	if proposed != nil {
		if reason := guardrail.CheckSteeringID(proposed.ID); reason != "" {
			// The index never repeats a malformed id; the caller knows its own.
			report.Invalid = append(report.Invalid, SteeringReportIssue{ID: proposed.ID, Reason: reason})
		}
	}
	return report, nil
}

// steeringLayers are the steering lists the pack of connector's scope in cfg
// is composed with (guardrailCustomizations).
func steeringLayers(cfg *config.Config, connector string) []guardrail.SteeringLayer {
	var layers []guardrail.SteeringLayer
	for _, layer := range cfg.SteeringLayersForConnector(connector) {
		layers = append(layers, guardrail.SteeringLayer{Scope: layer.Scope, Entries: steeringEntries(layer.Entries)})
	}
	return layers
}

// steeringView is what a configuration gives each scope.
type steeringView struct {
	cfg     *config.Config
	derived map[string]config.DerivedGuardrailProfile
	cache   *guardrail.RulePackCache
	// packs holds the entries of each composed pack, by its key.
	packs map[string]map[string]guardrail.SteeringEntry
}

func (v *steeringView) derive() (err error) {
	v.derived, err = v.cfg.DeriveGuardrailProfiles()
	return err
}

func (v *steeringView) config(profile string) *config.Config {
	if profile == "" {
		return v.cfg
	}
	return v.derived[profile].Config
}

func (v *steeringView) pack(scope SteeringReportScope) (*guardrail.RulePack, error) {
	if scope.Connector == "" {
		return loadGlobalRulePack(v.cache, v.config(scope.Profile), "global")
	}
	return loadConnectorRulePack(v.cache, v.config(scope.Profile), scope.Connector, "connector "+scope.Connector)
}

// on is whether answers in scope are steered (steeringOn).
func (v *steeringView) on(scope SteeringReportScope) bool {
	cfg := v.config(scope.Profile)
	if scope.Connector == "" {
		return steeringDeployment(cfg) && cfg.SteeringEnabledForConnector("")
	}
	return steeringOn(cfg, scope.Connector)
}

// entries are the entries on in scope, by ID, nil when its pack cannot be
// read. Only the steering of the scope's rules is composed: a text is not
// checked against the rules an opt-in pack adds.
func (v *steeringView) entries(scope SteeringReportScope) map[string]guardrail.SteeringEntry {
	cfg := v.config(scope.Profile)
	composed := globalRulePackScope(cfg)
	if scope.Connector != "" {
		composed = connectorRulePackScope(cfg, scope.Connector)
	}
	var layers []config.GuardrailRulesConfig
	for _, layer := range composed.layers {
		if len(layer.Steering) > 0 {
			layers = append(layers, config.GuardrailRulesConfig{Steering: layer.Steering})
		}
	}
	composed.layers = layers
	key := composed.key()
	if entries, ok := v.packs[key]; ok {
		return entries
	}
	var entries map[string]guardrail.SteeringEntry
	if pack, err := loadScopedRulePack(v.cache, cfg, composed, ""); err == nil {
		entries = map[string]guardrail.SteeringEntry{}
		for _, entry := range pack.SteeringIndex().List(nil) {
			entries[entry.ID] = entry.SteeringEntry
		}
	}
	v.packs[key] = entries
	return entries
}

// with is v with the rules of scope changed (config.WithScopeRules).
func (v *steeringView) with(scope SteeringReportScope, change func(*config.GuardrailRulesConfig)) (*steeringView, error) {
	cfg, err := v.cfg.WithScopeRules(scope.Connector, scope.Profile, change)
	if err != nil {
		return nil, err
	}
	out := &steeringView{cfg: cfg, cache: v.cache, packs: v.packs}
	return out, out.derive()
}

// compare fills in report.Scopes and returns the Apart rows of each of the
// entries listed for its scope. Whether a scope follows the report's is read
// from what it gets with steering and every entry on there, and then off, so
// it holds for every way one scope wins over another.
func (v *steeringView) compare(report *SteeringReport, listed []guardrail.ListedSteering) (map[string][]SteeringEntryScope, error) {
	set := func(on bool) func(*config.GuardrailRulesConfig) {
		return func(rules *config.GuardrailRulesConfig) {
			rules.SteeringEnabled = &on
			// Without the opt-outs of its own, then with one of every entry.
			rules.Steering = slices.DeleteFunc(slices.Clone(rules.Steering), func(e config.GuardrailSteeringEntry) bool {
				return strings.TrimSpace(e.Instead) == ""
			})
			for _, entry := range listed {
				if !on {
					rules.Steering = append(rules.Steering, config.GuardrailSteeringEntry{ID: entry.ID})
				}
			}
		}
	}
	whenOn, err := v.with(report.Scope, set(true))
	if err != nil {
		return nil, err
	}
	whenOff, err := v.with(report.Scope, set(false))
	if err != nil {
		return nil, err
	}
	follows := func(scope SteeringReportScope, id string) bool {
		_, on := whenOn.entries(scope)[id]
		_, off := whenOff.entries(scope)[id]
		return on && !off
	}

	apart := map[string][]SteeringEntryScope{}
	for _, entry := range listed {
		apart[entry.ID] = []SteeringEntryScope{}
	}
	for _, scope := range steeringScopes(v.cfg, report.Scope.Connector) {
		report.Scopes = append(report.Scopes, SteeringScopeState{SteeringReportScope: scope, Set: ownSteeringSwitch(v.cfg, scope),
			On: v.on(scope), Follows: whenOn.on(scope) && !whenOff.on(scope)})
		if scope == report.Scope || !report.Scope.contains(scope) || scope.Connector != "" && steeredHookBlocks[scope.Connector] == nil {
			continue
		}
		entries := v.entries(scope)
		if entries == nil {
			continue
		}
		for _, entry := range listed {
			here, on := entries[entry.ID]
			row := SteeringEntryScope{SteeringReportScope: scope, On: on, Follows: follows(scope, entry.ID)}
			same := on == entry.On && (!on || sameSteering(here, entry.SteeringEntry))
			// An entry a wider scope turned off is not the report's scope's to turn on.
			if !same || !row.Follows && follows(report.Scope, entry.ID) {
				apart[entry.ID] = append(apart[entry.ID], row)
			}
		}
	}
	return apart, nil
}

// contains reports that inner is s or a narrower scope in it.
func (s SteeringReportScope) contains(inner SteeringReportScope) bool {
	return (s.Connector == "" || s.Connector == inner.Connector) && (s.Profile == "" || s.Profile == inner.Profile)
}

// sameSteering reports that a and b steer the same rules with the same text.
func sameSteering(a, b guardrail.SteeringEntry) bool {
	return a.FindingPattern == b.FindingPattern && a.Why == b.Why && a.Instead == b.Instead &&
		a.Preventive == b.Preventive && a.Note == b.Note
}

// steeringScopes are every connector, then each connector cfg names or the
// gateway steers and asked, then the same under each profile.
func steeringScopes(cfg *config.Config, asked string) []SteeringReportScope {
	connectors := append(profileConnectorNames(cfg), "", asked)
	for name := range steeredHookBlocks {
		connectors = append(connectors, name)
	}
	for name := range cfg.Guardrail.Connectors {
		connectors = append(connectors, config.NormalizeConnectorName(name))
	}
	slices.Sort(connectors)
	connectors = slices.Compact(connectors)
	var scopes []SteeringReportScope
	for _, profile := range append([]string{""}, slices.Sorted(maps.Keys(cfg.Guardrail.Profiles))...) {
		for _, connector := range connectors {
			scopes = append(scopes, SteeringReportScope{Connector: connector, Profile: profile})
		}
	}
	return scopes
}

// ownSteeringSwitch is the steering_enabled scope sets itself, nil when it
// inherits.
func ownSteeringSwitch(cfg *config.Config, scope SteeringReportScope) *bool {
	rules, connectors := &cfg.Guardrail.Rules, cfg.Guardrail.Connectors
	if scope.Profile != "" {
		profile := cfg.Guardrail.Profiles[scope.Profile]
		rules, connectors = profile.Rules, profile.Connectors
	}
	if scope.Connector != "" {
		rules = nil
		for name, settings := range connectors {
			if config.NormalizeConnectorName(name) == scope.Connector {
				rules = settings.Rules
			}
		}
	}
	if rules == nil {
		return nil
	}
	return rules.SteeringEnabled
}

// operatorRuleIDs are the IDs of the rules cfg's packs and CodeGuard's rules
// folder hold, as steering is matched on them (steeringRuleID). It reports
// false when a pack cannot be read.
func operatorRuleIDs(cache *guardrail.RulePackCache, cfg *config.Config) ([]string, bool) {
	ids := scanner.NewCodeGuardScanner(cfg.Scanners.CodeGuard).RuleIDs()
	for _, dir := range cfg.ReferencedRulePackDirs() {
		pack, err := cache.Load(dir)
		if err != nil {
			return nil, false
		}
		ids = append(ids, pack.RuleIDs()...)
	}
	for i, id := range ids {
		ids[i] = steeringRuleID(id)
	}
	return ids, true
}
