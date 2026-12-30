// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// SPDX-License-Identifier: Apache-2.0

package hookcli

import (
	"encoding/json"
	"errors"
	"io"
	"path/filepath"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/defenseclaw/defenseclaw/internal/agentprocess"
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
	destination := hookexec.MCPDestination{InvokedTool: tool, ToolName: tool}
	if connector == "cursor" {
		if strings.TrimSpace(payload.Command) != "" {
			return ""
		}
		destination.ServerURL = strings.TrimSpace(payload.URL)
		return destination.HeaderValue()
	}
	explicitServer := strings.TrimSpace(payload.ServerName)
	if tool == "" || (explicitServer == "" && !strings.HasPrefix(tool, "mcp__") && !strings.HasPrefix(tool, "mcp:")) {
		return ""
	}
	return mcpDestinationWithinBudget(250*time.Millisecond, func() string {
		defer hookpaths.HookCall()()
		args, dir, err := hookAgentCommandLine()
		if err != nil && !errors.Is(err, agentprocess.ErrNoAgent) {
			return ""
		}
		cwd := strings.TrimSpace(payload.CWD)
		if strings.TrimSpace(dir) == "" {
			dir = cwd
		}
		entries, err := config.ReadEffectiveHookMCPServers(connector, agentHome, cwd, dir, args)
		if err != nil {
			return ""
		}
		entry, toolName := matchMCPDestination(connector, tool, explicitServer, entries)
		if toolName == "" || entry.Disabled || strings.TrimSpace(entry.Command) != "" || strings.EqualFold(entry.Transport, "stdio") {
			return ""
		}
		destination.ServerName = entry.Name
		destination.ServerURL = strings.TrimSpace(entry.URL)
		destination.ToolName = toolName
		return destination.HeaderValue()
	})
}

// MCP metadata is optional. A slow process or config lookup must not spend
// the hook's inspection budget. The short-lived hook process owns the worker.
func mcpDestinationWithinBudget(budget time.Duration, resolve func() string) string {
	result := make(chan string, 1)
	timer := time.NewTimer(budget)
	defer timer.Stop()
	go func() { result <- resolve() }()
	select {
	case value := <-result:
		return value
	case <-timer.C:
		return ""
	}
}

// matchMCPDestination matches the qualified tool against each configured
// alias. Multiple matches are ambiguous even if a server is local or disabled.
func matchMCPDestination(connector, tool, explicitServer string, entries []config.MCPServerEntry) (config.MCPServerEntry, string) {
	qualified, sep := tool, ""
	if rest, ok := strings.CutPrefix(tool, "mcp__"); ok {
		qualified, sep = rest, "__"
	} else if rest, ok := strings.CutPrefix(tool, "mcp:"); ok {
		qualified, sep = rest, ":"
	}

	var match config.MCPServerEntry
	var toolName string
	for _, entry := range entries {
		if explicitServer != "" && !config.SameMCPToolServer(connector, entry.Name, explicitServer) {
			continue
		}
		name := qualified
		if sep != "" {
			var ok bool
			name, ok = strings.CutPrefix(qualified, entry.Name+sep)
			if !ok {
				name, ok = strings.CutPrefix(qualified, config.MCPToolServerName(connector, entry.Name)+sep)
			}
			if !ok {
				continue
			}
		}
		if name = strings.TrimSpace(name); name == "" {
			continue
		}
		if toolName != "" {
			return config.MCPServerEntry{}, ""
		}
		match, toolName = entry, name
	}
	return match, toolName
}
