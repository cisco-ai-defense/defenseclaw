// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// SPDX-License-Identifier: Apache-2.0

package shirudo

import (
	"encoding/json"
	"fmt"
)

const ruleTableVersion = 2

// PolicyFilename is the file supplied to the shield's build.
const PolicyFilename = "dc_policy.bin"

// RulesFilename is the rule table published beside the policy.
const RulesFilename = "shirudo-rules.json"

// EncodeRuleTable is the rule table WritePlan publishes beside p's policy.
func EncodeRuleTable(p Policy) ([]byte, error) {
	_, rules, err := planArtifacts(p)
	return rules, err
}

// planArtifacts encodes both files from the same policy. A writer must not
// publish a policy whose recorded indexes have no unambiguous control IDs.
func planArtifacts(p Policy) (policy, rules []byte, err error) {
	table := RuleTable{Version: ruleTableVersion, Rules: append([]RuleEntry{}, p.rules...), Homes: p.homes, Protected: p.protected}
	for _, anchor := range p.Anchors {
		if anchor.Agent < 0 || anchor.Agent >= len(p.Agents) {
			return nil, nil, fmt.Errorf("shirudo: anchor %s names agent %d of %d", anchor.Path, anchor.Agent, len(p.Agents))
		}
		table.Anchors = append(table.Anchors, AnchorEntry{
			Path: anchor.Path, Dev: anchor.File.Dev, Ino: anchor.File.Ino,
			Agent: p.Agents[anchor.Agent].Exe.String(), Connector: anchor.Connector,
		})
	}
	byIndex, err := table.byIndex()
	if err != nil {
		return nil, nil, fmt.Errorf("shirudo: invalid plan rule table: %w", err)
	}
	referenced := make(map[uint16]bool, len(byIndex))
	for _, target := range p.Targets {
		if _, ok := byIndex[target.Rule]; !ok {
			return nil, nil, fmt.Errorf("shirudo: policy rule %d is missing from the rule table", target.Rule)
		}
		referenced[target.Rule] = true
	}
	if len(referenced) != len(byIndex) {
		return nil, nil, fmt.Errorf("shirudo: rule table contains indexes unused by the policy")
	}
	encoding, err := p.MarshalBinary()
	if err != nil {
		return nil, nil, err
	}
	raw, err := json.Marshal(table)
	if err != nil {
		return nil, nil, fmt.Errorf("shirudo: encode plan rule table: %w", err)
	}
	return encoding, append(raw, '\n'), nil
}

func (table RuleTable) byIndex() (map[uint16]string, error) {
	if table.Version != ruleTableVersion {
		return nil, fmt.Errorf("expected a version %d rule table", ruleTableVersion)
	}
	byIndex := make(map[uint16]string, len(table.Rules))
	for _, rule := range table.Rules {
		if rule.Control == "" || byIndex[rule.Index] != "" || rule.Index >= TargetMax {
			return nil, fmt.Errorf("empty, repeated or out-of-range rule %d", rule.Index)
		}
		byIndex[rule.Index] = rule.Control
	}
	return byIndex, nil
}
