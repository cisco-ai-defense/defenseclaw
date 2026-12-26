// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/guardrail"
	"github.com/defenseclaw/defenseclaw/internal/redaction"
)

// When several rules block one call, the agent reads the worst rule's advice
// first. When the 512-byte cap cannot hold every rule's advice, the worst
// rule's is the one it reads, whole.
func TestSeveralRulesOnOneBlockAdviseTheWorstFirst(t *testing.T) {
	steeringTestHome(t)
	on := true
	const call = `{"hook_event_name":"PreToolUse","session_id":"steer-order","cwd":"/repo","tool_name":"Bash",` +
		`"tool_input":{"command":"dd if=/dev/zero of=/dev/disk2; rm -rf ~/"}}`
	const worst, lesser = "Move the folder to the project trash directory.", "Write the image to a file in the build folder."
	longest := func(text string) string {
		const filler = " Check the team runbook."
		return text + strings.Repeat(filler, (guardrail.MaxSteeringTextBytes-len(text))/len(filler))
	}
	for _, connector := range []string{"codex", "claudecode"} {
		answer := func(shape func(string) string) string {
			t.Helper()
			cfg := steeringTestConfig(&on,
				config.GuardrailSteeringEntry{ID: "OPS-DISK", FindingPattern: "CMD-DD-IF", Why: shape("A device write erases every volume on it."), Instead: shape(lesser)},
				config.GuardrailSteeringEntry{ID: "OPS-DELETE", FindingPattern: "CMD-RM-RF", Why: shape("Deleted files cannot be restored."), Instead: shape(worst)})
			cfg.Guardrail.Connector = connector
			api, ctx := steeringAPI(t, cfg, connector)
			reply := steeringHookAnswer(t, api, ctx, connector, call)
			findings := fmt.Sprint(reply["findings"])
			if disk, remove := strings.Index(findings, "CMD-DD-IF"), strings.Index(findings, "CMD-RM-RF"); disk < 0 || remove < disk {
				t.Fatalf("control: want the lesser rule's finding first, got %s", findings)
			}
			return nativeDecisionReason(reply)
		}
		short := answer(func(text string) string { return text })
		if first, second := strings.Index(short, worst), strings.Index(short, lesser); first < 0 || second < first {
			t.Errorf("%s: want %q, then %q:\n%s", connector, worst, lesser, short)
		}
		capped := answer(longest)
		if !strings.HasSuffix(capped, " "+longest(worst)) || strings.Contains(capped, "Write the image") {
			t.Errorf("%s: want only the worst rule's advice, whole:\n%s", connector, capped)
		}
	}
}

// Rules of one severity give the advice of the entry listed first, which is
// the stricter of two built-in ones, whatever order the rules were found in or
// joined the block. An operator's own entry goes ahead of the built-in ones,
// and a worse rule ahead of a stricter text.
func TestRulesOfOneSeverityGiveTheStricterAdvice(t *testing.T) {
	steeringTestHome(t)
	const account, passwd = "privilege.posix_non_root_uid_zero_account_write", "PATH-ETC-PASSWD"
	const own = "Send the account request to the platform team's queue, name the host, the account and the reason, and leave every system file on this machine as it is until the platform team has answered it."
	operator := config.GuardrailSteeringEntry{ID: "OPS-ACCOUNTS", FindingPattern: passwd, Why: "The platform team owns the accounts on this machine.", Instead: own}
	critical := func(rule string) RuleFinding { return RuleFinding{RuleID: rule, Severity: "CRITICAL"} }
	high := func(rule string) RuleFinding { return RuleFinding{RuleID: rule, Severity: "HIGH"} }
	on := true
	req := agentHookRequest{ConnectorName: "claudecode", HookEventName: "PreToolUse"}
	for _, tc := range []struct {
		name    string
		found   []RuleFinding
		entries []config.GuardrailSteeringEntry
		want    string
	}{
		{"one severity", []RuleFinding{critical(passwd), critical(account)}, nil, "STEER-PERSISTENCE"},
		{"the softer rule is worse", []RuleFinding{high(account), critical(passwd)}, nil, "STEER-SYSTEM-CONFIG"},
		{"the operator's entry", []RuleFinding{critical(account), critical(passwd)}, []config.GuardrailSteeringEntry{operator}, "OPS-ACCOUNTS"},
	} {
		cfg := steeringClaudeCodeConfig(&on)
		cfg.Guardrail.Rules.Steering = tc.entries
		api, ctx := steeringAPI(t, cfg, "claudecode")
		steer := func(findings ...RuleFinding) steeringResult {
			return api.steeringFor(ctx, "claudecode", steerBlock, &ToolInspectVerdict{Action: "block", DetailedFindings: findings}, redaction.SinkPolicyDefault)
		}
		first, second := tc.found[0], tc.found[1]
		for order, got := range map[string]steeringResult{
			"found in this order":      steer(first, second),
			"found in the other order": steer(second, first),
			"the second joins":         api.foldedHookSteering(ctx, req, steer(first), []RuleFinding{second}, agentHookResponse{Action: "block", RawAction: "block"}),
			"the first joins":          api.foldedHookSteering(ctx, req, steer(second), []RuleFinding{first}, agentHookResponse{Action: "block", RawAction: "block"}),
		} {
			if !slices.Equal(got.EntryIDs, []string{tc.want}) {
				t.Errorf("%s, %s: steered by %v, want %s", tc.name, order, got.EntryIDs, tc.want)
			}
		}
	}

	cfg := steeringClaudeCodeConfig(&on)
	cfg.Guardrail.RulePackDir = filepath.Join(guardrailPoliciesRoot(t), "strict")
	api, ctx := steeringAPI(t, cfg, "claudecode")
	reply := steeringHookAnswer(t, api, ctx, "claudecode", `{"hook_event_name":"PreToolUse","session_id":"steer-order","cwd":"/repo","tool_name":"Write",`+
		`"tool_input":{"file_path":"/etc/passwd","content":"root:x:0:0:root:/root:/bin/bash\nops:x:0:0:Ops:/root:/bin/bash\n"}}`)
	reason := nativeDecisionReason(reply)
	if strings.Index(reason, passwd) > strings.Index(reason, account) || !strings.Contains(reason, passwd) {
		t.Fatalf("control: want a block that names %s before %s:\n%s", passwd, account, reason)
	}
	if want := builtinSteeringEntry(t, "STEER-PERSISTENCE").Instead; !strings.HasSuffix(reason, " Instead: "+want) {
		t.Errorf("a new root account in /etc/passwd: want the answer to end in %q:\n%s", want, reason)
	}
}
