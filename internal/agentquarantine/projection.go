// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// SPDX-License-Identifier: Apache-2.0

package agentquarantine

import (
	"bytes"
	"encoding/json"
	"io"
)

// Message is the denial text shared by the gateway and the native hook.
const Message = "AI Defense quarantined this agent."

// CheckedHeader confirms that the gateway used a trusted projection for the
// event. A successful response from an older gateway cannot clear a native
// hook's known local quarantine.
const CheckedHeader = "X-DefenseClaw-Quarantine-Checked"

// HookProjection is the local view for managed hook launchers. It contains no
// tenant or device identifiers. A trusted machine scope protects the file and
// the controller writes this view only after checking the enrolled target.
type HookProjection struct {
	Version    int  `json:"version"`
	ClaudeCode bool `json:"claude_code"`
	Codex      bool `json:"codex"`
}

const (
	hookProjectionVersion = 1
	maxHookProjectionSize = 1024
)

// Project derives the hook view for the current authenticated enrollment.
func (s State) Project(enrollment Enrollment) HookProjection {
	return HookProjection{
		Version:    hookProjectionVersion,
		ClaudeCode: s.Blocks(enrollment, "claudecode", "PreToolUse"),
		Codex:      s.Blocks(enrollment, "codex", "PreToolUse"),
	}
}

// CanBlockHook covers the native hooks that can prevent a new action.
func CanBlockHook(connector, event string) bool {
	return (connector == "claudecode" || connector == "codex") &&
		(event == "UserPromptSubmit" || event == "PreToolUse")
}

func decodeHookProjection(raw []byte) (HookProjection, bool) {
	if len(raw) > maxHookProjectionSize {
		return HookProjection{}, false
	}

	decoder := json.NewDecoder(bytes.NewReader(raw))
	if token, err := decoder.Token(); err != nil || token != json.Delim('{') {
		return HookProjection{}, false
	}

	var version *int
	var claudeCode, codex *bool
	for decoder.More() {
		key, err := decoder.Token()
		if err != nil {
			return HookProjection{}, false
		}
		switch key {
		case "version":
			if version != nil || decoder.Decode(&version) != nil || version == nil {
				return HookProjection{}, false
			}
		case "claude_code":
			if claudeCode != nil || decoder.Decode(&claudeCode) != nil || claudeCode == nil {
				return HookProjection{}, false
			}
		case "codex":
			if codex != nil || decoder.Decode(&codex) != nil || codex == nil {
				return HookProjection{}, false
			}
		default:
			return HookProjection{}, false
		}
	}
	if token, err := decoder.Token(); err != nil || token != json.Delim('}') {
		return HookProjection{}, false
	}
	if _, err := decoder.Token(); err != io.EOF || version == nil || *version != hookProjectionVersion ||
		claudeCode == nil || codex == nil {
		return HookProjection{}, false
	}
	return HookProjection{Version: *version, ClaudeCode: *claudeCode, Codex: *codex}, true
}

// Blocks applies a successfully decoded projection to a registered event.
func (projection HookProjection) Blocks(connector, event string) bool {
	if projection.Version != hookProjectionVersion || !CanBlockHook(connector, event) {
		return false
	}
	switch connector {
	case "claudecode":
		return projection.ClaudeCode
	case "codex":
		return projection.Codex
	default:
		return false
	}
}
