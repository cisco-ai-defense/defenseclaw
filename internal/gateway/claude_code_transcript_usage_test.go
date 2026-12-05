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
	data := []byte("{\"type\":\"assistant\",\"message\":{\"role\":\"assistant\",\"model\":\"claude-sonnet\",\"usage\":{\"input_tokens\":14,\"output_tokens\":6}}}\n")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	usage := claudeCodeTranscriptUsage(path, home)
	if usage.PromptTokens != 14 || usage.CompletionTokens != 6 || usage.TotalTokens != 20 {
		t.Fatalf("usage=%+v", usage)
	}
	if err := os.WriteFile(path, append(data, []byte("{\"type\":\"assistant\",\"message\":{\"role\":\"assistant\",\"usage\":{}}}\n")...), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := claudeCodeTranscriptUsage(path, home); got != (hookTokenUsage{}) {
		t.Fatalf("stale prior-turn usage=%+v", got)
	}
	if err := os.WriteFile(path, append(data, []byte("{\"type\":\"assistant\",\"message\":{\"role\":\"assistant\"}}\n")...), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := claudeCodeTranscriptUsage(path, home); got != (hookTokenUsage{}) {
		t.Fatalf("stale prior-turn usage without field=%+v", got)
	}
	other := t.TempDir()
	if got := claudeCodeTranscriptUsage(path, other); got != (hookTokenUsage{}) {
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
	if got := claudeCodeTranscriptUsage(link, home); got != (hookTokenUsage{}) {
		t.Fatalf("symlink usage=%+v", got)
	}
}
