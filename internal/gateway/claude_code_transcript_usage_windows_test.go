// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build windows

package gateway

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/testenv"
	"github.com/defenseclaw/defenseclaw/internal/winpath"
)

func TestClaudeCodeTranscriptUsageJunctionConfinedToVerifiedHome(t *testing.T) {
	home, err := winpath.EvalLinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	outside := t.TempDir()
	inside := filepath.Join(home, "inside")
	if err := os.Mkdir(inside, 0o700); err != nil {
		t.Fatal(err)
	}
	data := []byte("{\"type\":\"assistant\",\"uuid\":\"current-message\",\"message\":{\"role\":\"assistant\",\"usage\":{\"input_tokens\":14,\"output_tokens\":6}}}\n")
	for _, dir := range []string{inside, outside} {
		if err := os.WriteFile(filepath.Join(dir, "session.jsonl"), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	testenv.Junction(t, inside, filepath.Join(home, "inside-link"))
	if got := claudeCodeTranscriptUsage(filepath.Join(home, "inside-link", "session.jsonl"), home, "current-message", ""); got.TotalTokens != 20 {
		t.Fatalf("in-home junction usage=%+v", got)
	}
	testenv.Junction(t, outside, filepath.Join(home, "outside-link"))
	if got := claudeCodeTranscriptUsage(filepath.Join(home, "outside-link", "session.jsonl"), home, "current-message", ""); got != (hookTokenUsage{}) {
		t.Fatalf("outside junction usage=%+v", got)
	}
}
