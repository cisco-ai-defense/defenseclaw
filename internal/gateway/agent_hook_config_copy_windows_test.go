// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build windows

package gateway

import "testing"

// TestWindowsCopyItemOntoAgentHookConfigIsJudgedAsItsWrite: on a Windows
// host, Copy-Item or Move-Item onto an agent hook config, with the home
// spelled as Windows spells it (C:\Users\alice) and backslash paths, is
// judged at least as the Set-Content of the same file, in every tier, on
// /inspect/tool, the Claude Code PowerShell tool, the Codex hook (its Bash
// tool runs PowerShell on Windows) and every shell route (Copilot, Cursor,
// Devin, Kiro, OpenCode).
func TestWindowsCopyItemOntoAgentHookConfigIsJudgedAsItsWrite(t *testing.T) {
	fx12WindowsHost(t)
	codex := fx12Route{name: "codex/Bash", conn: "codex", event: "PreToolUse",
		body: func(cwd, command string) map[string]any {
			return shapeParityEnvelope("PreToolUse", cwd, "Bash", map[string]any{"command": command})
		},
		headers: map[string]string{"X-DefenseClaw-Hook-Event": "PreToolUse", "X-DefenseClaw-Hook-Contract": defaultTestCodexHookContract}}
	routes := append([]fx12Route{fx12ClaudePowerShell, codex}, fx12ShellRoutes()...)
	agentHookConfigCopyParity(t, `C:\Users\alice`, `\`, true, routes)
}
