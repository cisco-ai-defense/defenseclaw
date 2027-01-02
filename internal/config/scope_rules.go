// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"maps"
	"slices"
)

// SetSteeringEntry saves entry in r's steering list as `defenseclaw guardrail
// steer add` does: in place of the first entry with its id, without the
// others, else at the end.
func (r *GuardrailRulesConfig) SetSteeringEntry(entry GuardrailSteeringEntry) {
	sameID := func(e GuardrailSteeringEntry) bool { return e.ID == entry.ID }
	position := slices.IndexFunc(r.Steering, sameID)
	r.Steering = slices.DeleteFunc(slices.Clone(r.Steering), sameID)
	if position < 0 {
		position = len(r.Steering)
	}
	r.Steering = slices.Insert(r.Steering, position, entry)
}

// WithScopeRules is a private copy of c with change made to the
// guardrail.rules of the scope connector and profile name ("" for every
// connector, or no profile). change gets a copy that shares its lists with c,
// so it replaces a list and never writes into one. Nothing is written.
func (c *Config) WithScopeRules(connector, profile string, change func(*GuardrailRulesConfig)) (*Config, error) {
	out, err := copyConfigSharingProfiles(c)
	if err != nil {
		return nil, err
	}
	with := func(rules *GuardrailRulesConfig) *GuardrailRulesConfig {
		var next GuardrailRulesConfig
		if rules != nil {
			next = *rules
		}
		change(&next)
		return &next
	}
	withConnector := func(connectors map[string]PerConnectorGuardrailConfig) map[string]PerConnectorGuardrailConfig {
		next := maps.Clone(connectors)
		if next == nil {
			next = map[string]PerConnectorGuardrailConfig{}
		}
		key := connectorEntryKey(next, normalizeConnectorKey(connector))
		own := next[key]
		own.Rules = with(own.Rules)
		next[key] = own
		return next
	}
	g := &out.Guardrail
	switch {
	case profile != "":
		// The copy shares the profiles with c.
		g.Profiles = maps.Clone(g.Profiles)
		own := g.Profiles[profile]
		if connector != "" {
			own.Connectors = withConnector(own.Connectors)
		} else {
			own.Rules = with(own.Rules)
		}
		g.Profiles[profile] = own
	case connector != "":
		g.Connectors = withConnector(g.Connectors)
	default:
		g.Rules = *with(&g.Rules)
	}
	return out, nil
}
