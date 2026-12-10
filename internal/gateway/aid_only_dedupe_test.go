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

package gateway

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/telemetry"
)

// envelopePrompt is user text whose OpenClaw-envelope strip changes the
// inspected text, so the proxy runs its F-1265 raw re-inspection.
const envelopePrompt = "Sender (untrusted metadata):\n```json\n{\"id\":\"agent-ui\"}\n```\nPlease summarize the release notes."

// recordingAIDInspector is an AID Inspector that counts the calls made for
// the envelope prompt (as opposed to completion-direction calls).
type recordingAIDInspector struct {
	mu          sync.Mutex
	promptCalls int
	verdict     *ScanVerdict
}

func (r *recordingAIDInspector) Inspect(messages []ChatMessage) *ScanVerdict {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, m := range messages {
		if m.Role == "user" && m.Content == envelopePrompt {
			r.promptCalls++
			break
		}
	}
	return r.verdict
}

func (r *recordingAIDInspector) SetTelemetry(_ *telemetry.Provider) {}

// countingContentInspector counts prompt-direction Inspect calls on a
// non-managed (content-based) inspector.
type countingContentInspector struct {
	*mockInspector
	mu      sync.Mutex
	prompts int
}

func (c *countingContentInspector) Inspect(ctx context.Context, direction, content string, messages []ChatMessage, model, mode string) *ScanVerdict {
	if direction == "prompt" {
		c.mu.Lock()
		c.prompts++
		c.mu.Unlock()
	}
	return c.mockInspector.Inspect(ctx, direction, content, messages, model, mode)
}

func envelopeChatBody(t *testing.T) []byte {
	return mustJSON(t, map[string]interface{}{
		"model":    "gpt-4",
		"messages": []map[string]interface{}{{"role": "user", "content": envelopePrompt}},
	})
}

func TestPromptInspectionText_EnvelopeChangesText(t *testing.T) {
	if promptInspectionText(envelopePrompt) == envelopePrompt {
		t.Fatal("fixture must make the envelope strip change the text, or the raw re-inspection never runs")
	}
}

// Under aid_only (managed mode) the inspector decides on the messages
// alone, so the raw re-inspection would send AID the identical request.
func TestAIDOnly_ChatCompletionEnvelopeCallsAIDOnce(t *testing.T) {
	g := NewGuardrailInspector("remote", nil, nil, "")
	stub := &recordingAIDInspector{verdict: allowVerdict("ai-defense")}
	g.SetCiscoInspector(stub)
	proxy := newTestProxy(t, &mockProvider{}, g, "action")
	proxy.SetAIDOnly(true)

	postChat(t, proxy, envelopeChatBody(t))

	if stub.promptCalls != 1 {
		t.Fatalf("AID prompt calls = %d, want 1 (raw re-inspection must be skipped in managed mode)", stub.promptCalls)
	}
}

func TestAIDOnly_PassthroughEnvelopeCallsAIDOnce(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"chatcmpl-x","object":"chat.completion","choices":[]}`))
	}))
	defer upstream.Close()

	g := NewGuardrailInspector("remote", nil, nil, "")
	stub := &recordingAIDInspector{verdict: allowVerdict("ai-defense")}
	g.SetCiscoInspector(stub)
	proxy := newForwardingProxy(t, upstream.URL)
	proxy.inspector = g
	proxy.SetAIDOnly(true)

	// /chat/completions is routed to handleChatCompletion; use the
	// Anthropic Messages shape to stay on handlePassthrough.
	postPassthrough(t, proxy, upstream.URL, "/v1/messages", nil, envelopeChatBody(t))

	if stub.promptCalls != 1 {
		t.Fatalf("AID prompt calls = %d, want 1 (raw re-inspection must be skipped in managed mode)", stub.promptCalls)
	}
}

// Outside managed mode the inspector reads content, so the raw
// re-inspection (F-1265) must still run.
func TestNonManaged_ChatCompletionEnvelopeStillInspectsRaw(t *testing.T) {
	insp := &countingContentInspector{mockInspector: newMockInspector()}
	proxy := newTestProxy(t, &mockProvider{}, insp, "action")

	postChat(t, proxy, envelopeChatBody(t))

	if insp.prompts != 2 {
		t.Fatalf("prompt inspections = %d, want 2 (stripped + raw)", insp.prompts)
	}
}
