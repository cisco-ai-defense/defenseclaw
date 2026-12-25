// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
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

// SteeringReport is the steering one scope of a configuration gives, and
// whether steering is on in every scope.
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
	// BlockText is what a tool call blocked before it runs is told.
	BlockText string `json:"block_text"`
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
// checks proposed, when set, as if it were saved in that scope
// (config.WithSteeringEntry). Nothing is written.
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
		saved, err := cfg.WithSteeringEntry(name, profile, *proposed)
		if err != nil {
			return nil, err
		}
		cfg = saved
	}
	derived, err := cfg.DeriveGuardrailProfiles()
	if err != nil {
		return nil, err
	}
	scoped := cfg
	if profile != "" {
		scoped = derived[profile].Config
	}
	cache := guardrail.NewRulePackCache()
	load := func() (*guardrail.RulePack, error) { return loadGlobalRulePack(cache, scoped, "global") }
	if name != "" {
		load = func() (*guardrail.RulePack, error) {
			return loadConnectorRulePack(cache, scoped, name, "connector "+name)
		}
	}
	pack, err := load()
	if err != nil {
		return nil, err
	}
	index := pack.SteeringIndex()
	report := &SteeringReport{
		WireVersion:       steeringReportWireVersion,
		SteeredConnectors: []string{},
		Scope:             SteeringReportScope{Connector: name, Profile: profile},
		Scopes:            steeringScopeStates(cfg, derived, name),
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
	ownRuleIDs := sync.OnceValues(func() ([]string, bool) { return operatorRuleIDs(cache, cfg) })
	answeredEarlier := index.AnsweredEarlier(ownRuleIDs)
	for _, entry := range index.List(steeringLayers(scoped, name)) {
		row := SteeringReportEntry{ID: entry.ID, On: entry.On, From: entry.From, FindingPattern: entry.FindingPattern,
			Preventive: entry.Preventive, Why: entry.Why, Instead: entry.Instead}
		if entry.On && entry.FindingPattern != "" {
			row.BlockText = steeringWordingFor(steerBlock, []guardrail.SteeringEntry{entry.SteeringEntry}, true).Sentence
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

// steeringScopeStates is the switch of every connector, of each connector cfg
// names or the gateway steers, and of each profile and its connectors. asked,
// unless "", is in each of them also where cfg does not name it.
func steeringScopeStates(cfg *config.Config, derived map[string]config.DerivedGuardrailProfile, asked string) []SteeringScopeState {
	own := func(rules *config.GuardrailRulesConfig) *bool {
		if rules == nil {
			return nil
		}
		return rules.SteeringEnabled
	}
	var states []SteeringScopeState
	add := func(scoped *config.Config, connector, profile string, set *bool) {
		on := steeringOn(scoped, connector)
		if connector == "" {
			on = steeringDeployment(scoped) && scoped.SteeringEnabledForConnector("")
		}
		states = append(states, SteeringScopeState{SteeringReportScope{connector, profile}, set, on})
	}
	addConnectors := func(scoped *config.Config, profile string, sets map[string]*bool) {
		for _, connector := range slices.Sorted(maps.Keys(sets)) {
			add(scoped, connector, profile, sets[connector])
		}
	}
	named := func(connectors map[string]config.PerConnectorGuardrailConfig) map[string]*bool {
		sets := map[string]*bool{}
		if asked != "" {
			sets[asked] = nil
		}
		for name, settings := range connectors {
			sets[config.NormalizeConnectorName(name)] = own(settings.Rules)
		}
		return sets
	}

	add(cfg, "", "", cfg.Guardrail.Rules.SteeringEnabled)
	connectors := named(cfg.Guardrail.Connectors)
	for name := range steeredHookBlocks {
		if _, ok := connectors[name]; !ok {
			connectors[name] = nil
		}
	}
	addConnectors(cfg, "", connectors)
	for _, name := range slices.Sorted(maps.Keys(derived)) {
		profile := cfg.Guardrail.Profiles[name]
		add(derived[name].Config, "", name, own(profile.Rules))
		addConnectors(derived[name].Config, name, named(profile.Connectors))
	}
	return states
}

// operatorRuleIDs are the IDs of the rules cfg's packs and CodeGuard's rules
// folder hold. It reports false when a pack cannot be read.
func operatorRuleIDs(cache *guardrail.RulePackCache, cfg *config.Config) ([]string, bool) {
	ids := scanner.NewCodeGuardScanner(cfg.Scanners.CodeGuard).RuleIDs()
	for _, dir := range cfg.ReferencedRulePackDirs() {
		pack, err := cache.Load(dir)
		if err != nil {
			return nil, false
		}
		ids = append(ids, pack.RuleIDs()...)
	}
	return ids, true
}
