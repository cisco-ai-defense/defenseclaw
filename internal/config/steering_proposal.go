// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"maps"
	"slices"
)

// WithSteeringEntry is a private copy of c with entry saved in the
// guardrail.rules.steering list of the scope connector and profile name ("" for
// every connector, or no profile), as `defenseclaw guardrail steer add` saves
// it: in place of the first entry with its id there, without the others, else
// at the end. Nothing is written.
func (c *Config) WithSteeringEntry(connector, profile string, entry GuardrailSteeringEntry) (*Config, error) {
	out, err := copyConfigSharingProfiles(c)
	if err != nil {
		return nil, err
	}
	with := func(rules *GuardrailRulesConfig) *GuardrailRulesConfig {
		var next GuardrailRulesConfig
		if rules != nil {
			next = *rules
		}
		sameID := func(e GuardrailSteeringEntry) bool { return e.ID == entry.ID }
		position := slices.IndexFunc(next.Steering, sameID)
		next.Steering = slices.DeleteFunc(slices.Clone(next.Steering), sameID)
		if position < 0 {
			position = len(next.Steering)
		}
		next.Steering = slices.Insert(next.Steering, position, entry)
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
