// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/testenv"
)

func TestClaudeCodeTranscriptUsageConfinedToVerifiedHome(t *testing.T) {
	home := t.TempDir()
	path := filepath.Join(home, "session.jsonl")
	data := []byte("{\"type\":\"assistant\",\"uuid\":\"current-message\",\"message\":{\"role\":\"assistant\",\"model\":\"claude-sonnet\",\"content\":[{\"type\":\"text\",\"text\":\"current response\"}],\"usage\":{\"input_tokens\":14,\"output_tokens\":6}}}\n")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	usage := claudeCodeTranscriptUsage(path, home, "current-message", "")
	if usage.PromptTokens != 14 || usage.CompletionTokens != 6 || usage.TotalTokens != 20 {
		t.Fatalf("usage=%+v", usage)
	}
	if got := claudeCodeTranscriptUsage(path, home, "", "current response"); got != usage {
		t.Fatalf("response match usage=%+v", got)
	}
	if got := claudeCodeTranscriptUsage(path, home, "", "different response"); got != (hookTokenUsage{}) {
		t.Fatalf("unmatched response usage=%+v", got)
	}
	if got := claudeCodeTranscriptUsage(path, home, "", ""); got != (hookTokenUsage{}) {
		t.Fatalf("unbound usage=%+v", got)
	}
	multi := []byte("{\"type\":\"user\"}\n" +
		"{\"type\":\"assistant\",\"message\":{\"id\":\"previous-call\",\"role\":\"assistant\",\"usage\":{\"input_tokens\":10,\"cache_read_input_tokens\":40,\"output_tokens\":5}}}\n" +
		"{\"type\":\"assistant\",\"uuid\":\"current-message\",\"message\":{\"id\":\"current-call\",\"role\":\"assistant\",\"content\":[{\"type\":\"text\",\"text\":\"current response\"}],\"usage\":{\"input_tokens\":3,\"cache_creation_input_tokens\":10,\"output_tokens\":2}}}\n")
	if err := os.WriteFile(path, multi, 0o600); err != nil {
		t.Fatal(err)
	}
	if got := claudeCodeTranscriptUsage(path, home, "current-message", ""); got.PromptTokens != 63 || got.CompletionTokens != 7 || got.TotalTokens != 70 {
		t.Fatalf("multi-call cached usage=%+v", got)
	}
	unkeyed := []byte("{\"type\":\"user\"}\n" +
		"{\"type\":\"assistant\",\"uuid\":\"older-row\",\"message\":{\"role\":\"assistant\",\"usage\":{\"input_tokens\":14,\"output_tokens\":6}}}\n" +
		"{\"type\":\"assistant\",\"uuid\":\"current-message\",\"message\":{\"role\":\"assistant\",\"usage\":{\"input_tokens\":14,\"output_tokens\":6}}}\n")
	if err := os.WriteFile(path, unkeyed, 0o600); err != nil {
		t.Fatal(err)
	}
	if got := claudeCodeTranscriptUsage(path, home, "current-message", ""); got.TotalTokens != 20 {
		t.Fatalf("unkeyed repeated usage=%+v, want only the bound reply", got)
	}
	if err := os.WriteFile(path, append(data, []byte("{\"type\":\"user\"}\n")...), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := claudeCodeTranscriptUsage(path, home, "current-message", "current response"); got != (hookTokenUsage{}) {
		t.Fatalf("previous-turn usage=%+v", got)
	}
	if err := os.WriteFile(path, append(data, []byte("{\"type\":\"assistant\",\"message\":{\"role\":\"assistant\",\"usage\":{}}}\n")...), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := claudeCodeTranscriptUsage(path, home, "current-message", "current response"); got != (hookTokenUsage{}) {
		t.Fatalf("stale prior-turn usage=%+v", got)
	}
	if err := os.WriteFile(path, append(data, []byte("{\"type\":\"assistant\",\"message\":{\"role\":\"assistant\"}}\n")...), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := claudeCodeTranscriptUsage(path, home, "current-message", "current response"); got != (hookTokenUsage{}) {
		t.Fatalf("stale prior-turn usage without field=%+v", got)
	}
	other := t.TempDir()
	if got := claudeCodeTranscriptUsage(path, other, "current-message", "current response"); got != (hookTokenUsage{}) {
		t.Fatalf("cross-home usage=%+v", got)
	}
	outside := filepath.Join(other, "outside.jsonl")
	if err := os.WriteFile(outside, data, 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(home, "outside.jsonl")
	testenv.Symlink(t, outside, link)
	if got := claudeCodeTranscriptUsage(link, home, "current-message", "current response"); got != (hookTokenUsage{}) {
		t.Fatalf("symlink usage=%+v", got)
	}
}

func TestClaudeCodeTranscriptUsageParentSwapStaysInVerifiedHome(t *testing.T) {
	home := t.TempDir()
	inside := filepath.Join(home, "inside")
	outside := t.TempDir()
	if err := os.Mkdir(inside, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, fixture := range []struct {
		dir    string
		tokens int
	}{{inside, 14}, {outside, 99}} {
		data := []byte(fmt.Sprintf(`{"type":"assistant","uuid":"current-message","message":{"role":"assistant","content":[{"type":"text","text":"current response"}],"usage":{"input_tokens":%d,"output_tokens":1}}}`+"\n", fixture.tokens))
		if err := os.WriteFile(filepath.Join(fixture.dir, "session.jsonl"), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	link := filepath.Join(home, "current")
	testenv.Symlink(t, inside, link)
	path := filepath.Join(link, "session.jsonl")
	if got := claudeCodeTranscriptUsage(path, home, "current-message", ""); got.PromptTokens != 14 {
		t.Fatalf("internal absolute link usage=%+v", got)
	}
	// A previous pathname check can succeed, then the caller-controlled
	// parent link can change before the open. The open must enforce the home
	// boundary itself, through the opened home directory.
	if resolved, err := filepath.EvalSymlinks(path); err != nil || !insideHome(home, resolved) {
		t.Fatalf("inside control resolved=%q err=%v", resolved, err)
	}
	if err := os.Remove(link); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, link); err != nil {
		t.Fatal(err)
	}
	if file, err := openClaudeCodeTranscript(home, path); err == nil {
		file.Close()
		t.Fatal("rooted open accepted a parent link outside the verified home")
	}
	if got := claudeCodeTranscriptUsage(path, home, "current-message", ""); got != (hookTokenUsage{}) {
		t.Fatalf("outside parent link usage=%+v", got)
	}
}

func TestClaudeCodeTranscriptUsageCountsEachToolTurnCallOnce(t *testing.T) {
	home := t.TempDir()
	path := filepath.Join(home, "tool-turn.jsonl")
	rows := []byte(`{"type":"user","message":{"role":"user","content":"please inspect this"}}
{"type":"assistant","uuid":"thinking-one","message":{"id":"call-one","role":"assistant","content":[{"type":"thinking","thinking":"working"}],"usage":{"input_tokens":10,"output_tokens":5}}}
{"type":"assistant","uuid":"tool-one","message":{"id":"call-one","role":"assistant","content":[{"type":"tool_use","name":"Read"}],"usage":{"input_tokens":10,"output_tokens":5}}}
{"type":"user","message":{"role":"user","content":[{"type":"tool_result","content":"file content"}]}}
{"type":"assistant","uuid":"thinking-two","message":{"id":"call-two","role":"assistant","content":[{"type":"thinking","thinking":"done soon"}],"usage":{"input_tokens":3,"cache_creation_input_tokens":7,"output_tokens":2}}}
{"type":"assistant","uuid":"text-two","message":{"id":"call-two","role":"assistant","content":[{"type":"text","text":"done"}],"usage":{"input_tokens":3,"cache_creation_input_tokens":7,"output_tokens":2}}}
`)
	if err := os.WriteFile(path, rows, 0o600); err != nil {
		t.Fatal(err)
	}
	usage := claudeCodeTranscriptUsage(path, home, "call-two", "done")
	if usage.PromptTokens != 20 || usage.CompletionTokens != 7 || usage.TotalTokens != 27 {
		t.Fatalf("tool turn usage=%+v, want 20 input and 7 output across two distinct calls", usage)
	}
}

func TestExtractHookSuppliedTranscriptUsageGAP0071(t *testing.T) {
	payload := map[string]interface{}{
		"hook_event_name": "Stop",
		"defenseclaw_transcript_usage": map[string]interface{}{
			"input_tokens":  float64(150),
			"output_tokens": float64(45),
			"total_tokens":  float64(195),
			"model":         "claude-sonnet-4-5",
		},
	}
	got := extractHookSuppliedTranscriptUsage(payload)
	if got.PromptTokens != 150 || got.CompletionTokens != 45 || got.TotalTokens != 195 || got.Model != "claude-sonnet-4-5" {
		t.Fatalf("extractHookSuppliedTranscriptUsage = %+v", got)
	}
	// Reject negative token values.
	bad := map[string]interface{}{
		"defenseclaw_transcript_usage": map[string]interface{}{
			"input_tokens":  float64(-1),
			"output_tokens": float64(10),
		},
	}
	if got := extractHookSuppliedTranscriptUsage(bad); got != (hookTokenUsage{}) {
		t.Fatalf("negative tokens accepted: %+v", got)
	}
}
