// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"math"
	"strings"

	"github.com/defenseclaw/defenseclaw/internal/gateway/connector/hookexec"
)

// claudeCodeTranscriptUsage reads bounded usage from the newest assistant
// turn only when it matches the Stop hook's current response. For managed
// standalone calls, verifiedHome comes from the authenticated hook peer,
// never from the hook payload. A symlink outside that home is denied.
func claudeCodeTranscriptUsage(path, verifiedHome, messageID, lastAssistantMessage string) hookTokenUsage {
	if verifiedHome == "" || verifiedHome == unresolvedCallerHome {
		return hookTokenUsage{}
	}
	u := hookexec.ReadClaudeCodeTranscriptUsage(path, verifiedHome, messageID, lastAssistantMessage)
	return hookTokenUsage{
		Model:            u.Model,
		PromptTokens:     u.PromptTokens,
		CompletionTokens: u.CompletionTokens,
		TotalTokens:      u.TotalTokens,
	}
}

// extractHookSuppliedTranscriptUsage reads the bounded token usage summary that
// defenseclaw-hook extracted in the caller's user context on Stop/SubagentStop
// before posting to the gateway (GAP-0071).
func extractHookSuppliedTranscriptUsage(payload map[string]interface{}) hookTokenUsage {
	sub := objectAt(payload, hookexec.ClaudeTranscriptUsageKey)
	if sub == nil {
		return hookTokenUsage{}
	}
	for _, key := range []string{"input_tokens", "prompt_tokens", "output_tokens", "completion_tokens", "total_tokens"} {
		if raw, ok := sub[key]; ok {
			switch v := raw.(type) {
			case float64:
				if v < 0 {
					return hookTokenUsage{}
				}
			case int64:
				if v < 0 {
					return hookTokenUsage{}
				}
			case int:
				if v < 0 {
					return hookTokenUsage{}
				}
			}
		}
	}
	prompt := firstInt64(sub, "input_tokens", "prompt_tokens")
	completion := firstInt64(sub, "output_tokens", "completion_tokens")
	total := firstInt64(sub, "total_tokens")
	if prompt == 0 && completion == 0 {
		return hookTokenUsage{}
	}
	if prompt > math.MaxInt64-completion {
		return hookTokenUsage{}
	}
	if total == 0 {
		total = prompt + completion
	}
	return hookTokenUsage{
		Model:            strings.TrimSpace(firstHookTokenString(sub, "model")),
		PromptTokens:     prompt,
		CompletionTokens: completion,
		TotalTokens:      total,
	}
}
