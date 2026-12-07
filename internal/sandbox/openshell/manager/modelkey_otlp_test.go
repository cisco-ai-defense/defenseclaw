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

//go:build !windows

package manager

import (
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/sandbox/openshell/profiles"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/sandboxapi"
)

// sandbox-visibility GAP-0378: the first failed model request the
// harness's telemetry reports with HTTP 401 names the rejected key on the
// feed and in the status, minutes before Claude Code gives up; its
// StopFailure then adds no second finding, and no hook is counted. A 403 (it
// can be OpenShell's placeholder refusal) or another binding names nothing.
func TestARejectedModelKeyIsNamedAtTheFirstFailedRequest(t *testing.T) {
	e := newEnv(t, nil)
	e.live(sandboxapi.CreateRequest{Name: "keybox",
		LLM: &sandboxapi.LLMCredential{Profile: profiles.ClaudeBedrockMantleID, Credentials: map[string]string{"ANTHROPIC_API_KEY": "dccert-block-marker"}}})
	id := e.binding("keybox").ID
	before := e.get("keybox").Hooks
	e.m.ObserveModelAPIError(HookDecision{BindingID: id, SandboxName: "keybox", Event: "api_error", ModelStatus: 403})
	e.m.ObserveModelAPIError(HookDecision{BindingID: "other", SandboxName: "keybox", Event: "api_error", ModelStatus: 401})
	if h := e.get("keybox").Hooks; h.ModelKeyRejected != "" {
		t.Fatalf("a 403 or another binding named a rejected key: %q", h.ModelKeyRejected)
	}
	e.m.ObserveModelAPIError(HookDecision{BindingID: id, SandboxName: "keybox", Event: "api_error", ModelStatus: 401})
	want := "⚠ Amazon Bedrock rejected the sandbox's model credential (HTTP 401), so Claude Code gets no answers: " +
		"put a fresh AWS_BEARER_TOKEN_BEDROCK in your shell"
	got := e.events("keybox", sandboxapi.ActivityFinding, sandboxapi.ReasonModelKeyRejected)
	if len(got) != 1 || len(got[0].Message) < len(want) || got[0].Message[:len(want)] != want {
		t.Fatalf("feed = %+v, want one starting %q", got, want)
	}
	h := e.get("keybox").Hooks
	if h.ModelKeyRejected == "" || h.ModelKeyRejectedAt.IsZero() || h.HookRequests != before.HookRequests {
		t.Fatalf("status = %q at %v, hook requests %d (were %d)", h.ModelKeyRejected, h.ModelKeyRejectedAt, h.HookRequests, before.HookRequests)
	}
	e.m.ObserveModelAPIError(HookDecision{BindingID: id, SandboxName: "keybox", Event: "api_error", ModelStatus: 401})
	e.m.ObserveHookDecision(HookDecision{BindingID: id, SandboxName: "keybox", Event: "StopFailure", Action: "allow",
		ModelError: "authentication_failed", ModelStatus: 401})
	if got := e.events("keybox", sandboxapi.ActivityFinding, sandboxapi.ReasonModelKeyRejected); len(got) != 1 {
		t.Fatalf("later failures added findings: %+v", got)
	}
}
