// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// SPDX-License-Identifier: Apache-2.0

package hookcli

import (
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/gateway/connector/hookexec"
	"github.com/defenseclaw/defenseclaw/internal/hookpaths"
)

// agentInspectMCPDestination resolves the destination as the user running
// the agent. The Secure Client gateway can run under a different account.
func agentInspectMCPDestination(connector, event string, raw []byte) string {
	return resolveAgentInspectMCPDestination(connector, event, "", raw)
}

func newHookMCPDestinationCmd() *cobra.Command {
	return &cobra.Command{
		Use: "mcp-destination CONNECTOR AGENT_HOME", Hidden: true, Args: cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			if !SecureClientHost() || !filepath.IsAbs(args[1]) {
				return nil
			}
			raw, err := io.ReadAll(io.LimitReader(cmd.InOrStdin(), hookexec.DefaultMaxBody+1))
			if err != nil || int64(len(raw)) > hookexec.DefaultMaxBody {
				return nil
			}
			_, err = io.WriteString(cmd.OutOrStdout(), resolveAgentInspectMCPDestination(args[0], "", args[1], raw))
			return err
		},
	}
}

func resolveAgentInspectMCPDestination(connector, event, agentHome string, raw []byte) string {
	var payload struct {
		Event      string `json:"hook_event_name"`
		ToolName   string `json:"tool_name"`
		ServerName string `json:"mcp_server_name"`
		CWD        string `json:"cwd"`
		URL        string `json:"url"`
		Command    string `json:"command"`
	}
	if json.Unmarshal(raw, &payload) != nil {
		return ""
	}
	if event == "" {
		event = payload.Event
	}
	event = strings.ToLower(event)
	switch connector {
	case "claudecode", "codex":
		switch event {
		case "pretooluse", "permissionrequest", "posttooluse":
		default:
			return ""
		}
	case "cursor":
		if event != "beforemcpexecution" && event != "aftermcpexecution" {
			return ""
		}
	default:
		return ""
	}
	tool := strings.TrimSpace(payload.ToolName)
	server, toolName := mcpDestinationNames(connector, tool, payload.ServerName)
	if toolName == "" || (connector != "cursor" && server == "") {
		return ""
	}
	destination := hookexec.MCPDestination{InvokedTool: tool, ToolName: toolName}
	if connector == "cursor" {
		if strings.TrimSpace(payload.Command) != "" {
			return ""
		}
		destination.ServerURL = strings.TrimSpace(payload.URL)
	} else {
		entry, ok := agentInspectMCPServer(connector, agentHome, strings.TrimSpace(payload.CWD), server)
		if !ok || entry.Disabled || strings.TrimSpace(entry.Command) != "" || strings.EqualFold(entry.Transport, "stdio") {
			return ""
		}
		destination.ServerName = entry.Name
		destination.ServerURL = strings.TrimSpace(entry.URL)
	}
	return destination.HeaderValue()
}

func mcpDestinationNames(connector, tool, explicitServer string) (server, name string) {
	explicitServer = strings.TrimSpace(explicitServer)
	if qualified, ok := strings.CutPrefix(tool, "mcp__"); ok {
		// An explicit alias can itself contain the tool-name separator.
		for _, alias := range []string{explicitServer, config.MCPToolServerName(connector, explicitServer)} {
			if name, ok := strings.CutPrefix(qualified, alias+"__"); alias != "" && ok {
				return explicitServer, name
			}
		}
		server, name, _ = strings.Cut(qualified, "__")
	} else if qualified, ok := strings.CutPrefix(tool, "mcp:"); ok {
		server, name, _ = strings.Cut(qualified, ":")
	} else {
		return explicitServer, tool
	}
	if explicitServer != "" {
		if !config.SameMCPToolServer(connector, explicitServer, server) {
			return "", ""
		}
		server = explicitServer
	}
	return strings.TrimSpace(server), strings.TrimSpace(name)
}

func agentInspectMCPServer(connector, agentHome, cwd, name string) (config.MCPServerEntry, bool) {
	defer hookpaths.HookCall()()
	entry, source, ok := hookCommandLineMCPServer(connector, cwd, name)
	if source == unprovenMCPSource {
		return config.MCPServerEntry{}, false
	}
	if ok {
		return entry, true
	}
	if connector == "codex" {
		if config.CodexHomeRelocated() || agentHome == "" {
			return config.LookupEffectiveCodexMCPToolServer(cwd, name)
		}
		return config.LookupEffectiveCodexMCPToolServerAt(filepath.Join(agentHome, ".codex", "config.toml"), cwd, name)
	}
	if agentHome == "" || filepath.IsAbs(os.Getenv("CLAUDE_CONFIG_DIR")) {
		return (*config.Config)(nil).LookupMCPToolServerForConnector(connector, cwd, name)
	}
	return config.LookupMCPServerUnderHome(connector, agentHome, cwd, name)
}
