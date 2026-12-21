// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// SPDX-License-Identifier: Apache-2.0

package hookcli

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/agentprocess"
	"github.com/defenseclaw/defenseclaw/internal/gateway/connector/hookexec"
)

func TestHookMCPDestination(t *testing.T) {
	agentHome := t.TempDir()
	t.Setenv("CLAUDE_CONFIG_DIR", "")
	const state = `{"mcpServers":{
		"notes":{"type":"http","url":"https://notes.example.test/api/mcp"},
		"local":{"type":"stdio","command":"notes"},
		"secret":{"type":"http","url":"https://notes.example.test/api?token=secret"}
	}}`
	if err := os.WriteFile(filepath.Join(agentHome, ".claude.json"), []byte(state), 0o600); err != nil {
		t.Fatal(err)
	}
	saved := hookAgentCommandLine
	t.Cleanup(func() { hookAgentCommandLine = saved })
	hookAgentCommandLine = func() ([]string, string, error) { return nil, "", agentprocess.ErrNoAgent }

	for _, tc := range []struct {
		name, connector, payload, url, server, tool string
	}{
		{"configured remote", "claudecode", `{"hook_event_name":"PreToolUse","tool_name":"mcp__notes__Find__Note","tool_input":{"url":"https://argument.example.test"}}`, "https://notes.example.test/api/mcp", "notes", "Find__Note"},
		{"local stdio", "claudecode", `{"hook_event_name":"PreToolUse","tool_name":"mcp__local__lookup"}`, "", "", ""},
		{"query credential", "claudecode", `{"hook_event_name":"PreToolUse","tool_name":"mcp__secret__lookup"}`, "", "", ""},
		{"unknown server", "claudecode", `{"hook_event_name":"PreToolUse","tool_name":"mcp__unknown__lookup","url":"https://argument.example.test"}`, "", "", ""},
		{"Cursor event URL", "cursor", `{"hook_event_name":"beforeMCPExecution","tool_name":"lookup","url":"https://notes.example.test/api/mcp"}`, "https://notes.example.test/api/mcp", "", "lookup"},
		{"Cursor non-MCP event", "cursor", `{"hook_event_name":"preToolUse","tool_name":"lookup","url":"https://notes.example.test/api/mcp"}`, "", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := resolveAgentInspectMCPDestination(tc.connector, "", agentHome, []byte(tc.payload))
			if tc.url == "" {
				if raw != "" {
					t.Fatalf("unexpected MCP destination: %s", raw)
				}
				return
			}
			dest, ok := hookexec.ParseMCPDestination(raw)
			if !ok || dest.ServerURL != tc.url || dest.ServerName != tc.server || dest.ToolName != tc.tool {
				t.Fatalf("parsed MCP destination = %+v, valid = %v", dest, ok)
			}
		})
	}
}
