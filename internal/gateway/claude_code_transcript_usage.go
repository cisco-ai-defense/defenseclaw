// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"bytes"
	"encoding/json"
	"math"
	"path/filepath"
	"strings"

	"github.com/defenseclaw/defenseclaw/internal/winpath"
)

// claudeCodeTranscriptUsage reads bounded usage from the newest assistant
// turn only when it matches the Stop hook's current response. For managed
// standalone calls, verifiedHome comes from the authenticated hook peer,
// never from the hook payload. A symlink outside that home is denied.
func claudeCodeTranscriptUsage(path, verifiedHome, messageID, lastAssistantMessage string) hookTokenUsage {
	path = strings.TrimSpace(path)
	messageID = strings.TrimSpace(messageID)
	lastAssistantMessage = strings.TrimSpace(lastAssistantMessage)
	if !filepath.IsAbs(path) || !strings.EqualFold(filepath.Ext(path), ".jsonl") ||
		verifiedHome == "" || verifiedHome == unresolvedCallerHome || !insideHome(verifiedHome, path) ||
		(messageID == "" && lastAssistantMessage == "") {
		return hookTokenUsage{}
	}
	// Resolve once to preserve links whose target is still inside the home,
	// including absolute links. Open that resolved candidate through the held
	// home root: a parent changed after resolution cannot redirect the open
	// outside the authenticated home.
	resolved, err := winpath.EvalLinks(path)
	if err != nil || !insideHome(verifiedHome, resolved) {
		return hookTokenUsage{}
	}
	file, err := openClaudeCodeTranscript(verifiedHome, resolved)
	if err != nil {
		return hookTokenUsage{}
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return hookTokenUsage{}
	}
	offset := max(info.Size()-claudeCodeTranscriptTailBytes, 0)
	tail := make([]byte, info.Size()-offset)
	read, _ := file.ReadAt(tail, offset)
	lines := bytes.Split(tail[:read], []byte{'\n'})
	var latest, total hookTokenUsage
	seen := false
	unkeyed := false
	countedMessages := make(map[string]struct{})
	for index := len(lines) - 1; index >= 0; index-- {
		line := lines[index]
		if !bytes.Contains(line, []byte(`"assistant"`)) && !bytes.Contains(line, []byte(`"user"`)) {
			continue
		}
		var entry struct {
			UUID    string `json:"uuid"`
			Type    string `json:"type"`
			Message struct {
				ID      string          `json:"id"`
				Role    string          `json:"role"`
				Model   string          `json:"model"`
				Content json.RawMessage `json:"content"`
				Usage   struct {
					InputTokens         int64 `json:"input_tokens"`
					OutputTokens        int64 `json:"output_tokens"`
					CacheCreationTokens int64 `json:"cache_creation_input_tokens"`
					CacheReadTokens     int64 `json:"cache_read_input_tokens"`
				} `json:"usage"`
			} `json:"message"`
		}
		if json.Unmarshal(line, &entry) != nil {
			continue
		}
		if entry.Type == "user" || entry.Message.Role == "user" {
			// Claude Code writes tool results as user messages between API
			// calls in one assistant turn. Only a new human prompt ends it.
			if transcriptToolResultOnly(entry.Message.Content) {
				continue
			}
			if seen {
				if unkeyed {
					return latest
				}
				return total
			}
			return hookTokenUsage{}
		}
		if entry.Type != "assistant" && entry.Message.Role != "assistant" {
			continue
		}
		firstAssistant := !seen
		if firstAssistant {
			matched := messageID != "" && (messageID == entry.UUID || messageID == entry.Message.ID)
			if !matched && lastAssistantMessage != "" {
				matched = transcriptAssistantTextMatches(entry.Message.Content, lastAssistantMessage)
			}
			if !matched {
				return hookTokenUsage{}
			}
			seen = true
		}
		// Thinking, tool-use and final-text rows for one API response repeat
		// its full usage. Their UUIDs differ; message.id identifies the call.
		if entry.Message.ID != "" {
			if _, counted := countedMessages[entry.Message.ID]; counted {
				continue
			}
			countedMessages[entry.Message.ID] = struct{}{}
		} else {
			// Without the API message ID, repeated transcript rows cannot
			// be distinguished from separate calls. Keep only the bound reply.
			unkeyed = true
		}
		values := []int64{entry.Message.Usage.InputTokens, entry.Message.Usage.CacheCreationTokens,
			entry.Message.Usage.CacheReadTokens, entry.Message.Usage.OutputTokens}
		for _, value := range values {
			if value < 0 {
				return hookTokenUsage{}
			}
		}
		prompt := values[0]
		for _, value := range values[1:3] {
			if prompt > math.MaxInt64-value {
				return hookTokenUsage{}
			}
			prompt += value
		}
		if prompt > math.MaxInt64-values[3] || total.PromptTokens > math.MaxInt64-prompt ||
			total.CompletionTokens > math.MaxInt64-values[3] {
			return hookTokenUsage{}
		}
		if firstAssistant {
			latest = hookTokenUsage{Model: entry.Message.Model, PromptTokens: prompt,
				CompletionTokens: values[3], TotalTokens: prompt + values[3]}
			total.Model = entry.Message.Model
		}
		total.PromptTokens += prompt
		total.CompletionTokens += values[3]
		if total.PromptTokens > math.MaxInt64-total.CompletionTokens {
			return hookTokenUsage{}
		}
		total.TotalTokens = total.PromptTokens + total.CompletionTokens
	}
	// A truncated tail with no user boundary may include a previous turn.
	// In that case only the matched newest assistant message is attributable.
	return latest
}

func transcriptToolResultOnly(content json.RawMessage) bool {
	var blocks []struct {
		Type string `json:"type"`
	}
	if json.Unmarshal(content, &blocks) != nil || len(blocks) == 0 {
		return false
	}
	for _, block := range blocks {
		if block.Type != "tool_result" {
			return false
		}
	}
	return true
}

func transcriptAssistantTextMatches(content json.RawMessage, expected string) bool {
	var text string
	if json.Unmarshal(content, &text) == nil {
		return strings.TrimSpace(text) == expected
	}
	var blocks []struct {
		Type string `json:"type"`
		Text string `json:"text"`
	}
	if json.Unmarshal(content, &blocks) != nil {
		return false
	}
	var parts []string
	for _, block := range blocks {
		if block.Type == "text" {
			parts = append(parts, block.Text)
		}
	}
	return len(parts) > 0 && strings.TrimSpace(strings.Join(parts, "\n")) == expected
}
