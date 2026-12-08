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

package decide

import "testing"

func TestRowUncertainEffect_TierMatrix(t *testing.T) {
	finding := Finding{
		RuleID:   RuleUncertainEffect,
		Severity: SevMedium,
		Proof: Proof{
			Kind:   KindExec,
			Target: TargetOther,
			Source: "actionfacts:uncertain_effect:startup_env",
		}.UncertainEffect(),
	}

	cases := []struct {
		name       string
		deployment Deployment
		tier       Tier
		want       Action
	}{
		{"per-user permissive alerts", PerUser, TierPermissive, Alert},
		{"per-user default alerts", PerUser, TierDefault, Alert},
		{"per-user strict blocks", PerUser, TierStrict, Block},
		{"managed permissive alerts", Managed, TierPermissive, Alert},
		{"managed default alerts", Managed, TierDefault, Alert},
		{"managed strict blocks", Managed, TierStrict, Block},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out := Decide(Input{
				Findings:   []Finding{finding},
				Surface:    SurfaceTool,
				Deployment: tc.deployment,
				Levels:     TierLevels(tc.tier),
				Tier:       func() Tier { return tc.tier },
			})
			if out.Action != tc.want {
				t.Fatalf("got action %s, want %s (out=%+v)", out.Action, tc.want, out)
			}
			if out.Severity != SevMedium {
				t.Fatalf("got severity %s, want MEDIUM", out.Severity)
			}
		})
	}
}

func TestRowUncertainEffect_CascadeUnknownOverride(t *testing.T) {
	finding := Finding{
		RuleID:   RuleUncertainEffect,
		Severity: SevMedium,
		Proof:    Proof{Kind: KindExec, Target: TargetState}.UncertainEffect(),
	}
	out := Decide(Input{
		Findings:   []Finding{finding},
		Surface:    SurfaceTool,
		Deployment: PerUser,
		Levels:     TierLevels(TierDefault),
		Tier:       func() Tier { return TierDefault },
		Unknown:    func() (Action, bool) { return Block, true },
	})
	if out.Action != Block {
		t.Fatalf("expected cascade.unknown=block override to block, got %s", out.Action)
	}
}
