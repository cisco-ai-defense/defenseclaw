// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
)

// claudeCodeTranscriptUsage reads bounded usage from the newest assistant
// turn. For managed standalone calls, verifiedHome comes from the authenticated
// hook peer, never from the hook payload. A symlink outside that home is denied.
func claudeCodeTranscriptUsage(path, verifiedHome string) hookTokenUsage {
	path = strings.TrimSpace(path)
	if !filepath.IsAbs(path) || !strings.EqualFold(filepath.Ext(path), ".jsonl") ||
		verifiedHome == "" || verifiedHome == unresolvedCallerHome || !insideHome(verifiedHome, path) {
		return hookTokenUsage{}
	}
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil || !insideHome(verifiedHome, resolved) {
		return hookTokenUsage{}
	}
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() {
		return hookTokenUsage{}
	}
	file, err := os.Open(path)
	if err != nil {
		return hookTokenUsage{}
	}
	defer file.Close()
	opened, err := file.Stat()
	if err != nil || !os.SameFile(info, opened) {
		return hookTokenUsage{}
	}
	offset := max(info.Size()-claudeCodeTranscriptTailBytes, 0)
	tail := make([]byte, info.Size()-offset)
	read, _ := file.ReadAt(tail, offset)
	lines := bytes.Split(tail[:read], []byte{'\n'})
	for index := len(lines) - 1; index >= 0; index-- {
		line := lines[index]
		if !bytes.Contains(line, []byte(`"assistant"`)) {
			continue
		}
		var entry struct {
			Type    string `json:"type"`
			Message struct {
				Role  string `json:"role"`
				Model string `json:"model"`
				Usage struct {
					InputTokens  int64 `json:"input_tokens"`
					OutputTokens int64 `json:"output_tokens"`
				} `json:"usage"`
			} `json:"message"`
		}
		if json.Unmarshal(line, &entry) != nil || (entry.Type != "assistant" && entry.Message.Role != "assistant") {
			continue
		}
		input, output := entry.Message.Usage.InputTokens, entry.Message.Usage.OutputTokens
		if input < 0 || output < 0 || input+output < 0 {
			return hookTokenUsage{}
		}
		if input > 0 || output > 0 {
			return hookTokenUsage{Model: entry.Message.Model, PromptTokens: input, CompletionTokens: output, TotalTokens: input + output}
		}
		// Never fall back to an older turn's usage when the newest assistant
		// has no counts yet; that would charge this turn for another response.
		return hookTokenUsage{}
	}
	return hookTokenUsage{}
}
