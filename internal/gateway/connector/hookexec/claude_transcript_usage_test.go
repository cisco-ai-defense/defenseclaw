// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package hookexec

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestEnrichClaudeCodeStopTranscriptUsage(t *testing.T) {
	home := t.TempDir()
	origHome := claudeTranscriptHomeDir
	claudeTranscriptHomeDir = func() (string, error) { return home, nil }
	t.Cleanup(func() { claudeTranscriptHomeDir = origHome })

	transcriptDir := filepath.Join(home, ".claude", "projects", "demo")
	if err := os.MkdirAll(transcriptDir, 0o700); err != nil {
		t.Fatal(err)
	}
	transcript := filepath.Join(transcriptDir, "sess.jsonl")
	rows := `{"type":"user","message":{"role":"user","content":"say hello"}}
{"type":"assistant","uuid":"msg-1","message":{"id":"api-1","role":"assistant","model":"claude-sonnet-4-5","content":[{"type":"text","text":"Hello!"}],"usage":{"input_tokens":120,"cache_read_input_tokens":30,"output_tokens":45}}}
`
	if err := os.WriteFile(transcript, []byte(rows), 0o600); err != nil {
		t.Fatal(err)
	}

	stopPayload, err := json.Marshal(map[string]any{
		"hook_event_name":        "Stop",
		"session_id":             "sess-1",
		"transcript_path":        transcript,
		"last_assistant_message": "Hello!",
	})
	if err != nil {
		t.Fatal(err)
	}
	opts := Options{Connector: "claudecode", Event: "Stop", MaxBody: 1 << 20}
	enriched := enrichClaudeCodeStopTranscriptUsage(opts, stopPayload)
	var got map[string]any
	if err := json.Unmarshal(enriched, &got); err != nil {
		t.Fatalf("unmarshal enriched: %v", err)
	}
	u, ok := got[ClaudeTranscriptUsageKey].(map[string]any)
	if !ok {
		t.Fatalf("missing %s in %s", ClaudeTranscriptUsageKey, string(enriched))
	}
	if u["input_tokens"] != float64(150) || u["output_tokens"] != float64(45) ||
		u["total_tokens"] != float64(195) || u["model"] != "claude-sonnet-4-5" {
		t.Fatalf("unexpected usage summary: %+v", u)
	}

	// Secure Client must never read transcripts.
	scOpts := opts
	scOpts.SecureClient = true
	if out := enrichClaudeCodeStopTranscriptUsage(scOpts, stopPayload); string(out) != string(stopPayload) {
		t.Fatalf("SecureClient modified Stop payload: %s", string(out))
	}

	// Non-Stop events must not touch transcripts.
	prePayload := []byte(`{"hook_event_name":"PreToolUse","tool_name":"Bash","transcript_path":"` + filepath.ToSlash(transcript) + `"}`)
	preOpts := Options{Connector: "claudecode", Event: "PreToolUse", MaxBody: 1 << 20}
	if out := enrichClaudeCodeStopTranscriptUsage(preOpts, prePayload); string(out) != string(prePayload) {
		t.Fatalf("PreToolUse modified payload: %s", string(out))
	}

	// Transcript outside user home must be rejected.
	outside := filepath.Join(t.TempDir(), "escape.jsonl")
	if err := os.WriteFile(outside, []byte(rows), 0o600); err != nil {
		t.Fatal(err)
	}
	escapePayload, _ := json.Marshal(map[string]any{
		"hook_event_name":        "Stop",
		"transcript_path":        outside,
		"last_assistant_message": "Hello!",
	})
	if out := enrichClaudeCodeStopTranscriptUsage(opts, escapePayload); string(out) != string(escapePayload) {
		t.Fatalf("outside-home transcript was accepted: %s", string(out))
	}
}
