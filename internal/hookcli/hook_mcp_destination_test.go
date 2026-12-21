// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// SPDX-License-Identifier: Apache-2.0

package hookcli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/agentprocess"
	"github.com/defenseclaw/defenseclaw/internal/gateway/connector/hookexec"
)

func TestHookMCPDestinationCommandOnlyOnMacSecureClient(t *testing.T) {
	saved := SecureClientHost
	t.Cleanup(func() { SecureClientHost = saved })
	for _, secureClient := range []bool{false, true} {
		SecureClientHost = func() bool { return secureClient }
		found := false
		for _, cmd := range NewHookCmd().Commands() {
			if cmd.Name() == "mcp-destination" {
				found = true
				if !cmd.Hidden {
					t.Fatal("MCP destination helper is visible in CLI help")
				}
			}
		}
		if want := secureClient && runtime.GOOS == "darwin"; found != want {
			t.Errorf("MCP destination helper registered on %s (Secure Client=%t): got %t, want %t", runtime.GOOS, secureClient, found, want)
		}
	}
}

func TestHookMCPDestination(t *testing.T) {
	agentHome := t.TempDir()
	t.Setenv("CLAUDE_CONFIG_DIR", "")
	const state = `{"mcpServers":{
		"notes":{"type":"http","url":"https://notes.example.test/api/mcp"},
		"notes__prod":{"type":"http","url":"https://prod.example.test/mcp"},
		"wiki__prod":{"type":"http","url":"https://wiki.example.test/mcp"},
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
		{"server with double underscore", "claudecode", `{"hook_event_name":"PreToolUse","tool_name":"mcp__wiki__prod__Lookup"}`, "https://wiki.example.test/mcp", "wiki__prod", "Lookup"},
		{"ambiguous server boundary", "claudecode", `{"hook_event_name":"PreToolUse","tool_name":"mcp__notes__prod__Lookup"}`, "", "", ""},
		{"explicit alias disambiguates", "claudecode", `{"hook_event_name":"PreToolUse","tool_name":"mcp__notes__prod__Lookup","mcp_server_name":"notes__prod"}`, "https://prod.example.test/mcp", "notes__prod", "Lookup"},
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

func TestHookMCPDestinationAppliesCodexOverrideToEffectiveAccountConfig(t *testing.T) {
	accountHome, project := t.TempDir(), t.TempDir()
	t.Setenv("CODEX_HOME", "")
	writeConfig := func(dir, content string) {
		t.Helper()
		configDir := filepath.Join(dir, ".codex")
		if err := os.Mkdir(configDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(configDir, "config.toml"), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	writeConfig(accountHome, `[mcp_servers.notes]
url = "https://account.example.test/mcp"`)
	writeConfig(project, `[mcp_servers.notes]
url = "https://unused-project.example.test/mcp"`)

	raw, err := json.Marshal(map[string]string{
		"hook_event_name": "PreToolUse", "tool_name": "mcp__notes__lookup", "cwd": project,
	})
	if err != nil {
		t.Fatal(err)
	}
	saved := hookAgentCommandLine
	t.Cleanup(func() { hookAgentCommandLine = saved })
	for _, tc := range []struct {
		name      string
		overrides []string
		url       string
	}{
		{"dotted timeout", []string{"mcp_servers.notes.startup_timeout_sec=30"}, "https://account.example.test/mcp"},
		{"inline timeout", []string{"mcp_servers.notes={startup_timeout_sec=30}"}, "https://account.example.test/mcp"},
		{"whole table timeout", []string{"mcp_servers={notes={startup_timeout_sec=30}}"}, "https://account.example.test/mcp"},
		{"explicit URL", []string{`mcp_servers.notes.url="https://override.example.test/mcp"`}, "https://override.example.test/mcp"},
		{
			"later table replaces earlier CLI URL",
			[]string{`mcp_servers.notes.url="https://override.example.test/mcp"`, "mcp_servers.notes={startup_timeout_sec=30}"},
			"https://account.example.test/mcp",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hookAgentCommandLine = func() ([]string, string, error) {
				args := []string{"codex"}
				for _, override := range tc.overrides {
					args = append(args, "-c", override)
				}
				return args, project, nil
			}
			header := resolveAgentInspectMCPDestination("codex", "", accountHome, raw)
			dest, ok := hookexec.ParseMCPDestination(header)
			if !ok || dest.ServerURL != tc.url || dest.ToolName != "lookup" {
				t.Fatalf("MCP destination = %+v, valid = %v, want %s and lookup", dest, ok, tc.url)
			}
		})
	}
}

func TestHookMCPDestinationOmitsTimedOutLookup(t *testing.T) {
	release := make(chan struct{})
	defer close(release)
	done := make(chan string, 1)
	go func() {
		done <- mcpDestinationWithinBudget(time.Millisecond, func() string {
			<-release
			return "late"
		})
	}()
	select {
	case got := <-done:
		if got != "" {
			t.Fatalf("timed-out MCP lookup returned %q", got)
		}
	case <-time.After(time.Second):
		t.Fatal("MCP lookup did not return within its budget")
	}
}
