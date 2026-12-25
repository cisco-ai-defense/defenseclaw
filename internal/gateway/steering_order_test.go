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
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/guardrail"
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
