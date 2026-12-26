// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/guardrail"
)

// A rule's own block stands when a later check fails: the cascade policy
// errors, or the judge the strict pack asks about every call is offline. The
// answer names the rule's approved path. The failure's source steers only the
// block the failure itself made.
func TestAFailedCheckBesideARulesBlockKeepsTheRulesSteering(t *testing.T) {
	steeringTestHome(t)
	failingPolicy := cascadeModuleConfig(t, "strict",
		"package defenseclaw.cascade\nimport rego.v1\n\ndecisions contains {\"action\": x} if { x := input.tool }\n", "").scannerCfg.Guardrail
	on := true
	for _, check := range []struct {
		name, marker string
		source       guardrail.SteeringSource
	}{
		{"cascade policy error", cascadePolicyErrorID, guardrail.SourceEvaluationFault},
		{"judge offline", judgeUnavailableFinding, guardrail.SourceJudgeUnavailable},
	} {
		for _, call := range []struct{ name, command, want string }{
			{"a rule's block stands", steeringDeleteCommand, "STEER-RECURSIVE-DELETE"},
			{"the failure made the block", "echo hello", string(check.source)},
		} {
			t.Run(check.name+"/"+call.name, func(t *testing.T) {
				cfg := steeringTestConfig(&on)
				cfg.Guardrail.RulePackDir = failingPolicy.RulePackDir
				var api *APIServer
				var ctx context.Context
				if check.marker == judgeUnavailableFinding {
					api, ctx, _ = steeringJudgeAPI(t, cfg)
				} else {
					cfg.Guardrail.Cascade = failingPolicy.Cascade
					api, ctx = steeringCodexAPI(t, cfg)
				}
				policy, err := buildCascadePolicy(ctx, cfg)
				if err != nil {
					t.Fatal(err)
				}
				pinnedGeneration(ctx).CascadePolicy = policy
				resp := steeringCodexCall(api, ctx, "PreToolUse", call.command)
				if resp.Action != "block" || !strings.Contains(strings.Join(resp.Findings, " "), check.marker) {
					t.Fatalf("control: action %q, findings %v; want a block marked %s", resp.Action, resp.Findings, check.marker)
				}
				if !slices.Equal(resp.steering.EntryIDs, []string{call.want}) {
					t.Fatalf("steering ids %v, want %s: %q", resp.steering.EntryIDs, call.want, resp.Reason)
				}
			})
		}
	}
}
