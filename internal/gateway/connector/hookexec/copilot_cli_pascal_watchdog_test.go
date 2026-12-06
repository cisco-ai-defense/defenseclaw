// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// SPDX-License-Identifier: Apache-2.0

package hookexec

import (
	"strings"
	"testing"
	"time"
)

// The answer watchdog of a managed Local hook file call that Copilot CLI
// before 1.0.21 sends as its own event is armed as that CLI event (a tool
// gate, so it has a deadline), and its deadline deny is the CLI's own
// (top-level permissionDecision, no hookSpecificOutput), the same answer Run
// gives the mapped call.
func TestCopilotCLIPascalWatchdogAnswersAsTheCLIEvent(t *testing.T) {
	const budget = 300 * time.Millisecond
	shortAnswerBudget(t, budget)
	arm := func(t *testing.T, version, body string) string {
		t.Helper()
		answer := &firstWriteRecorder{}
		exited := make(chan int, 1)
		watchdog := ArmAnswerWatchdog(Options{
			Connector:         "copilot",
			HookSurface:       copilotVSCodeLocalSurface,
			Event:             "PreToolUse",
			ManagedEnterprise: true,
			StartedAt:         time.Now(),
			Stdout:            answer,
			Stderr:            answer,
			Exit:              func(code int) { exited <- code },
		}, []byte(body))
		if watchdog == nil {
			t.Fatalf("%s: no watchdog for a managed Copilot CLI preToolUse call", version)
		}
		select {
		case <-exited:
		case <-time.After(5 * time.Second):
			t.Fatalf("%s: no deadline answer", version)
		}
		out, _ := answer.read()
		return out
	}
	for _, version := range []string{"1.0.18", "1.0.20"} {
		out := arm(t, version, copilotCLIPascalFixture(t, version+"-PreToolUse.json"))
		if !copilotCLIDeny(out) || !strings.Contains(out, managedGatewayNoAnswerReason) {
			t.Fatalf("%s deadline answer %q, want the CLI deny naming %s", version, out, managedGatewayNoAnswerReason)
		}
	}
}
