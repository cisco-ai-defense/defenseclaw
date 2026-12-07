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
	"strings"
	"testing"
)

func TestPlanRuleTableRejectsMismatch(t *testing.T) {
	pattern, err := ParsePattern("fixture/config")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		edit func(*Policy)
		want string
	}{
		{"missing rule", func(p *Policy) { p.Targets[0].Rule = 1 }, "missing"},
		{"unused rule", func(p *Policy) {
			p.rules = append(p.rules, RuleEntry{Index: 1, Control: "kernel.fixture_other"})
		}, "unused"},
		{"duplicate index", func(p *Policy) { p.rules = append(p.rules, p.rules[0]) }, "repeated"},
		{"out-of-range index", func(p *Policy) { p.rules[0].Index = TargetMax }, "out-of-range"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := Policy{
				Agents:  []Agent{{Exe: pattern, Connector: 1}},
				Targets: []Target{{File: pattern, Rule: 0, Ops: OpOpenWrite, Connectors: 1}},
				rules:   []RuleEntry{{Index: 0, Control: "kernel.fixture"}},
			}
			tc.edit(&p)
			policy, rules, err := planArtifacts(p)
			if policy != nil || rules != nil || err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %d-byte policy, %s, %v", len(policy), rules, err)
			}
		})
	}
}
