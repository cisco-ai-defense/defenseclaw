// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// SPDX-License-Identifier: Apache-2.0

package hookexec

import (
	"encoding/json"
	"net/url"
	"strings"
)

const MCPDestinationHeader = "X-DefenseClaw-MCP-Destination"

const maxMCPDestinationHeader = 4096

// MCPDestination is reported by the local hook for its own tool event.
type MCPDestination struct {
	InvokedTool string `json:"invoked_tool"`
	ServerName  string `json:"server_name,omitempty"`
	ServerURL   string `json:"server_url"`
	ToolName    string `json:"tool_name"`
}

func (d MCPDestination) HeaderValue() string {
	raw, err := json.Marshal(d)
	if err != nil {
		return ""
	}
	if _, ok := ParseMCPDestination(string(raw)); !ok {
		return ""
	}
	return string(raw)
}

func ParseMCPDestination(raw string) (MCPDestination, bool) {
	var d MCPDestination
	if len(raw) == 0 || len(raw) > maxMCPDestinationHeader || json.Unmarshal([]byte(raw), &d) != nil ||
		strings.TrimSpace(d.InvokedTool) == "" || strings.TrimSpace(d.ToolName) == "" {
		return MCPDestination{}, false
	}
	// The path identifies the MCP endpoint. Suppress the destination if
	// URL credentials or other optional components are present.
	u, err := url.Parse(d.ServerURL)
	if err != nil || u.Hostname() == "" || (u.Scheme != "https" && u.Scheme != "http") ||
		u.User != nil || u.Opaque != "" || u.RawQuery != "" || u.ForceQuery || strings.Contains(d.ServerURL, "#") {
		return MCPDestination{}, false
	}
	return d, true
}
