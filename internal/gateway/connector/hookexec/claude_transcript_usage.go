// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package hookexec

import (
	"bytes"
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/defenseclaw/defenseclaw/internal/winpath"
)

// ClaudeTranscriptUsageKey is the bounded usage summary field that the
// user-context hook process attaches to Claude Code Stop / SubagentStop
// payloads when it can read the caller's transcript file. On managed Linux
// hosts, defenseclaw-gateway runs as User=defenseclaw with ProtectHome=true
// and cannot open user home transcripts directly (GAP-0071).
const ClaudeTranscriptUsageKey = "defenseclaw_transcript_usage"

const claudeTranscriptTailBytes = 256 << 10

// ClaudeTranscriptUsage is the bounded per-turn token usage summary extracted
// from a Claude Code JSONL session transcript.
type ClaudeTranscriptUsage struct {
	Model            string
	PromptTokens     int64
	CompletionTokens int64
	TotalTokens      int64
}

var claudeTranscriptHomeDir = os.UserHomeDir

// ReadClaudeCodeTranscriptUsage reads bounded usage from the newest assistant
// turn only when it matches the Stop hook's current response. A symlink outside
// verifiedHome is denied.
func ReadClaudeCodeTranscriptUsage(path, verifiedHome, messageID, lastAssistantMessage string) ClaudeTranscriptUsage {
	path = strings.TrimSpace(path)
	verifiedHome = strings.TrimSpace(verifiedHome)
	messageID = strings.TrimSpace(messageID)
	lastAssistantMessage = strings.TrimSpace(lastAssistantMessage)
	if !filepath.IsAbs(path) || !strings.EqualFold(filepath.Ext(path), ".jsonl") ||
		verifiedHome == "" || !transcriptInsideHome(verifiedHome, path) ||
		(messageID == "" && lastAssistantMessage == "") {
		return ClaudeTranscriptUsage{}
	}
	resolved, err := winpath.EvalLinks(path)
	if err != nil {
		return ClaudeTranscriptUsage{}
	}
	rootHome := verifiedHome
	if !transcriptInsideHome(rootHome, resolved) {
		if realHome, homeErr := winpath.EvalLinks(verifiedHome); homeErr == nil && transcriptInsideHome(realHome, resolved) {
			rootHome = realHome
		} else {
			return ClaudeTranscriptUsage{}
		}
	}
	file, err := OpenClaudeCodeTranscript(rootHome, resolved)
	if err != nil {
		return ClaudeTranscriptUsage{}
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return ClaudeTranscriptUsage{}
	}
	offset := max(info.Size()-claudeTranscriptTailBytes, 0)
	tail := make([]byte, info.Size()-offset)
	read, _ := file.ReadAt(tail, offset)
	lines := bytes.Split(tail[:read], []byte{'\n'})
	var latest, total ClaudeTranscriptUsage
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
			if transcriptToolResultOnly(entry.Message.Content) {
				continue
			}
			if seen {
				if unkeyed {
					return latest
				}
				return total
			}
			return ClaudeTranscriptUsage{}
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
				return ClaudeTranscriptUsage{}
			}
			seen = true
		}
		if entry.Message.ID != "" {
			if _, counted := countedMessages[entry.Message.ID]; counted {
				continue
			}
			countedMessages[entry.Message.ID] = struct{}{}
		} else {
			unkeyed = true
		}
		values := []int64{entry.Message.Usage.InputTokens, entry.Message.Usage.CacheCreationTokens,
			entry.Message.Usage.CacheReadTokens, entry.Message.Usage.OutputTokens}
		for _, value := range values {
			if value < 0 {
				return ClaudeTranscriptUsage{}
			}
		}
		prompt := values[0]
		for _, value := range values[1:3] {
			if prompt > math.MaxInt64-value {
				return ClaudeTranscriptUsage{}
			}
			prompt += value
		}
		if prompt > math.MaxInt64-values[3] || total.PromptTokens > math.MaxInt64-prompt ||
			total.CompletionTokens > math.MaxInt64-values[3] {
			return ClaudeTranscriptUsage{}
		}
		if firstAssistant {
			latest = ClaudeTranscriptUsage{Model: entry.Message.Model, PromptTokens: prompt,
				CompletionTokens: values[3], TotalTokens: prompt + values[3]}
			total.Model = entry.Message.Model
		}
		total.PromptTokens += prompt
		total.CompletionTokens += values[3]
		if total.PromptTokens > math.MaxInt64-total.CompletionTokens {
			return ClaudeTranscriptUsage{}
		}
		total.TotalTokens = total.PromptTokens + total.CompletionTokens
	}
	return latest
}

// enrichClaudeCodeStopTranscriptUsage extracts bounded turn usage from the
// caller's Claude Code transcript on Stop / SubagentStop and embeds it under
// ClaudeTranscriptUsageKey before sending the hook payload to the gateway.
// Non-Stop events return immediately without parsing JSON or touching disk.
func enrichClaudeCodeStopTranscriptUsage(opts Options, payload []byte) []byte {
	if opts.SecureClient || !strings.EqualFold(strings.TrimSpace(opts.Connector), "claudecode") || len(payload) == 0 {
		return payload
	}
	eventHint := strings.TrimSpace(opts.Event)
	if eventHint != "" && eventHint != "Stop" && eventHint != "SubagentStop" {
		return payload
	}
	if eventHint == "" && !bytes.Contains(payload, []byte("Stop")) {
		return payload
	}
	var obj map[string]any
	if json.Unmarshal(payload, &obj) != nil || obj == nil {
		return payload
	}
	event := firstJSONString(obj, "hook_event_name", "hookEventName")
	if event == "" {
		event = eventHint
	}
	if event != "Stop" && event != "SubagentStop" {
		return payload
	}
	if _, exists := obj[ClaudeTranscriptUsageKey]; exists {
		return payload
	}
	transcriptPath := firstJSONString(obj, "transcript_path", "transcriptPath")
	if event == "SubagentStop" {
		transcriptPath = firstJSONString(obj, "agent_transcript_path", "agentTranscriptPath")
	}
	if transcriptPath == "" {
		return payload
	}
	userHome, err := claudeTranscriptHomeDir()
	if err != nil || strings.TrimSpace(userHome) == "" {
		return payload
	}
	messageID := firstJSONString(obj, "message_id", "messageId")
	lastAssistantMessage := firstJSONString(obj, "last_assistant_message", "lastAssistantMessage")
	usage := ReadClaudeCodeTranscriptUsage(transcriptPath, userHome, messageID, lastAssistantMessage)
	if usage.PromptTokens == 0 && usage.CompletionTokens == 0 {
		return payload
	}
	summary := map[string]any{
		"input_tokens":  usage.PromptTokens,
		"output_tokens": usage.CompletionTokens,
		"total_tokens":  usage.TotalTokens,
	}
	if model := strings.TrimSpace(usage.Model); model != "" {
		summary["model"] = model
	}
	obj[ClaudeTranscriptUsageKey] = summary
	enriched, err := json.Marshal(obj)
	if err != nil || (opts.MaxBody > 0 && int64(len(enriched)) > opts.MaxBody) {
		return payload
	}
	return enriched
}

func firstJSONString(obj map[string]any, keys ...string) string {
	for _, k := range keys {
		if s, ok := obj[k].(string); ok {
			if trimmed := strings.TrimSpace(s); trimmed != "" {
				return trimmed
			}
		}
	}
	return ""
}

func transcriptInsideHome(home, path string) bool {
	home, path = strings.TrimSpace(home), strings.TrimSpace(path)
	if !filepath.IsAbs(home) || !filepath.IsAbs(path) || transcriptHasParentElement(path) {
		return false
	}
	if runtime.GOOS == "windows" {
		if strings.HasPrefix(path, `\\?\`) || strings.HasPrefix(path, `\\.\`) ||
			strings.Contains(path[len(filepath.VolumeName(path)):], ":") {
			return false
		}
		home, path = strings.ToLower(home), strings.ToLower(path)
	}
	rel, err := filepath.Rel(filepath.Clean(home), filepath.Clean(path))
	return err == nil && rel != "." && rel != ".." && !filepath.IsAbs(rel) &&
		!strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

func transcriptHasParentElement(path string) bool {
	for _, element := range strings.FieldsFunc(path, func(r rune) bool {
		return r == '/' || (runtime.GOOS == "windows" && r == '\\')
	}) {
		if element == ".." {
			return true
		}
	}
	return false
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
