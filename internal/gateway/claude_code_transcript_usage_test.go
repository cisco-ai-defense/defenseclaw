// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"os"
	"path/filepath"
	"testing"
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
		"{\"type\":\"assistant\",\"message\":{\"role\":\"assistant\",\"usage\":{\"input_tokens\":10,\"cache_read_input_tokens\":40,\"output_tokens\":5}}}\n" +
		"{\"type\":\"assistant\",\"uuid\":\"current-message\",\"message\":{\"role\":\"assistant\",\"content\":[{\"type\":\"text\",\"text\":\"current response\"}],\"usage\":{\"input_tokens\":3,\"cache_creation_input_tokens\":10,\"output_tokens\":2}}}\n")
	if err := os.WriteFile(path, multi, 0o600); err != nil {
		t.Fatal(err)
	}
	if got := claudeCodeTranscriptUsage(path, home, "current-message", ""); got.PromptTokens != 63 || got.CompletionTokens != 7 || got.TotalTokens != 70 {
		t.Fatalf("multi-call cached usage=%+v", got)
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
	if err := os.Symlink(outside, link); err != nil {
		t.Fatal(err)
	}
	if got := claudeCodeTranscriptUsage(link, home, "current-message", "current response"); got != (hookTokenUsage{}) {
		t.Fatalf("symlink usage=%+v", got)
	}
}
