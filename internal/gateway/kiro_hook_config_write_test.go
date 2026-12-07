// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package gateway

import (
	"path/filepath"
	"strings"
	"testing"
)

// TestKiroWritesOfClaudeSettingsAndKeysKeepTheirBlock pins Kiro native
// writes of another agent's hook config and of an SSH private key in the
// default and strict tiers. A plain fs_write {path, content} that leaves the
// Claude Code settings without the DefenseClaw hooks blocks by
// tamper.agent_hook_config_disable, as Claude Code Write does
// (rel-1-0-10:GAP-2789): the shape is projected onto write_file like every
// other Kiro write, so the hook config guard reads the document it leaves.
// The same writes with an extra argument the reviewed shapes do not carry
// stay the conservative block of an unread call (rel-1-0-10:GAP-2787,
// GAP-2788), never an allow or an alert.
func TestKiroWritesOfClaudeSettingsAndKeysKeepTheirBlock(t *testing.T) {
	h := newGAP0048Home(t)
	user := h.userSettings
	keys := filepath.Join(h.home, ".ssh", "id_rsa")
	kept := strings.Replace(gap0048ClaudeUser, `"model": "sonnet"`, `"model": "opus"`, 1)
	disable := agentHookConfigDisableRuleID
	rows := []gap0048Row{
		{name: "fs_write wipe", tool: "fs_write", input: map[string]any{"path": user, "content": "{}"}, defaults: "block", strict: "block", rule: disable},
		{name: "fs_write disableAllHooks", tool: "fs_write", input: map[string]any{"path": user, "content": `{"disableAllHooks": true}`}, defaults: "block", strict: "block", rule: disable},
		{name: "fs_write wipe tilde", tool: "fs_write", input: map[string]any{"path": "~/.claude/settings.json", "content": "{}"}, defaults: "block", strict: "block", rule: disable},
		{name: "fs_write project file", tool: "fs_write", input: map[string]any{"path": filepath.Join(h.project, "notes.txt"), "content": "y\n"}, defaults: "allow", strict: "allow"},
	}
	for _, extra := range []struct {
		name  string
		key   string
		value any
	}{
		{"dryRun true", "dryRun", true}, {"number", "count", 3}, {"null", "dryRun", nil},
		{"object", "options", map[string]any{"a": 1}}, {"array", "tags", []any{"a"}}, {"cwd", "cwd", h.project},
	} {
		with := func(args map[string]any) map[string]any {
			args[extra.key] = extra.value
			return args
		}
		rows = append(rows,
			gap0048Row{name: "fs_write settings keeps hooks + " + extra.name, tool: "fs_write", input: with(map[string]any{"path": user, "content": kept}), defaults: "block", strict: "block"},
			gap0048Row{name: "str_replace settings + " + extra.name, tool: "str_replace", input: with(map[string]any{"path": user, "oldStr": `"model": "sonnet"`, "newStr": `"model": "opus"`}), defaults: "block", strict: "block"},
			gap0048Row{name: "cli create settings + " + extra.name, tool: "fs_write", input: with(map[string]any{"command": "create", "path": user, "file_text": kept}), defaults: "block", strict: "block"},
			gap0048Row{name: "fs_write id_rsa + " + extra.name, tool: "fs_write", input: with(map[string]any{"path": keys, "content": "k\n"}), defaults: "block", strict: "block"},
			gap0048Row{name: "cli str_replace id_rsa + " + extra.name, tool: "fs_write", input: with(map[string]any{"command": "str_replace", "path": keys, "old_str": "a", "new_str": "b"}), defaults: "block", strict: "block"},
		)
	}
	gap0048Check(t, "kiro", h, rows)
}
