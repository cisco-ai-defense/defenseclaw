// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// SPDX-License-Identifier: Apache-2.0

package agentquarantine

import "encoding/json"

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

func projectionBlocks(raw []byte, connector, event string) bool {
	if !CanBlockHook(connector, event) || len(raw) > maxHookProjectionSize {
		return false
	}
	var projection HookProjection
	if err := json.Unmarshal(raw, &projection); err != nil || projection.Version != hookProjectionVersion {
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
