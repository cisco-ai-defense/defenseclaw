// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

// Package brokeredhomes implements the sensor helper's allowlisted home-directory
// discovery reader without pulling in internal/inventory's SQLite store or OTel
// dependencies.
package brokeredhomes

import (
	"path"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"unicode"

	"github.com/defenseclaw/defenseclaw/internal/inventory/aicatalog"
)

const (
	// ReportVersion is the OpDiscovery body schema.
	ReportVersion = 1

	CoverageReasonCapExceeded      = "cap_exceeded"
	CoverageReasonReadError        = "read_error"
	CoverageReasonPermissionDenied = "permission_denied"
	CoverageReasonParseError       = "parse_error"

	MaxEvidencePerSignal = 256
	MaxUserScanField     = 256

	MaxBrokeredHomes        = 256
	MaxBrokeredChildren     = 2 * MaxEvidencePerSignal
	MaxBrokeredPathElements = 8
	MaxBrokeredEntries      = 4096
	MaxBrokeredMCPShapes    = 16

	MCPShapeAmp           = "amp"
	MCPShapeCodexTOML     = "codex_toml"
	MCPShapeHermesYAML    = "hermes_yaml"
	MCPShapeClaudeJSON    = "claude_json"
	MCPShapeSettings      = "settings_jsonc"
	MCPShapeOpenCode      = "opencode"
	MCPShapeClaudeDesktop = "claude_desktop"
	MCPShapeNestedServers = "mcp_servers_nested"
	MCPShapeOpenClaw      = "openclaw"
	MCPShapeDotMCP        = "dot_mcp"
	MCPShapeClaudeState   = "claude_state"
)

var (
	HermesMCPKeyPaths   = [][]string{{"mcp_servers"}, {"mcp", "servers"}, {"mcpServers"}}
	SettingsMCPKeyPaths = [][]string{{"mcpServers"}, {"amp.mcpServers"}}
)

// BrokeredHomeReport is the OpDiscovery body.
type BrokeredHomeReport struct {
	Version   int            `json:"version"`
	Homes     []BrokeredHome `json:"homes,omitempty"`
	FilesRead int            `json:"files_read,omitempty"`
	Truncated bool           `json:"truncated,omitempty"`
}

// BrokeredHome is one home the helper read.
type BrokeredHome struct {
	Home    string              `json:"home"`
	UID     int                 `json:"uid"`
	User    string              `json:"user"`
	Entries []BrokeredHomeEntry `json:"entries,omitempty"`
	Refused int                 `json:"refused,omitempty"`
}

// BrokeredHomeEntry is one allowlisted path that exists in the home.
type BrokeredHomeEntry struct {
	Path              string              `json:"path"`
	Dir               bool                `json:"dir,omitempty"`
	ModTimeUnixNano   int64               `json:"mtime_ns,omitempty"`
	Children          []BrokeredHomeChild `json:"children,omitempty"`
	ChildrenTruncated bool                `json:"children_truncated,omitempty"`
	MCP               []BrokeredMCPConfig `json:"mcp,omitempty"`
}

// BrokeredHomeChild is a folder entry.
type BrokeredHomeChild struct {
	Name    string `json:"name"`
	Regular bool   `json:"regular,omitempty"`
}

// BrokeredMCPConfig is the server names of one MCP config.
type BrokeredMCPConfig struct {
	Shape   string   `json:"shape"`
	Servers []string `json:"servers,omitempty"`
	Partial string   `json:"partial,omitempty"`
}

// BrokeredHomeAllowlist is the fixed set of home-relative paths a brokered
// read may open, with what it may learn from each.
type BrokeredHomeAllowlist map[string]Allowance

// Allowance describes what a brokered read may inspect for one allowlisted path.
type Allowance struct {
	MCPShapes []string
	Children  bool
}

// NewBrokeredHomeAllowlist derives the allowlist from catalog.
func NewBrokeredHomeAllowlist(catalog []aicatalog.AISignature) BrokeredHomeAllowlist {
	allow := BrokeredHomeAllowlist{}
	add := func(candidate string, mcpConnector *string, children bool) {
		rel, ok := BrokeredRelativePath(candidate)
		if !ok {
			return
		}
		entry := allow[rel]
		if mcpConnector != nil {
			shape := BrokeredMCPShape(rel, *mcpConnector)
			if !slices.Contains(entry.MCPShapes, shape) {
				entry.MCPShapes = append(entry.MCPShapes, shape)
				sort.Strings(entry.MCPShapes)
			}
		}
		entry.Children = entry.Children || children
		allow[rel] = entry
	}
	for _, sig := range catalog {
		connector := sig.SupportedConnector
		for _, candidate := range sig.ConfigPaths {
			add(candidate, nil, false)
		}
		for _, candidate := range sig.MCPPaths {
			add(candidate, &connector, false)
		}
		for _, paths := range [][]string{sig.SkillPaths, sig.RulePaths, sig.PluginPaths} {
			for _, candidate := range paths {
				add(candidate, nil, true)
			}
		}
	}
	return allow
}

// Paths returns the allowlist in order.
func (a BrokeredHomeAllowlist) Paths() []string {
	out := make([]string, 0, len(a))
	for rel := range a {
		out = append(out, rel)
	}
	sort.Strings(out)
	return out
}

// BrokeredRelativePath returns a catalog candidate as a home-relative path.
func BrokeredRelativePath(candidate string) (string, bool) {
	candidate = strings.TrimSpace(candidate)
	if strings.ContainsAny(candidate, "$*?[\\") {
		return "", false
	}
	switch {
	case strings.HasPrefix(candidate, "~/"):
		candidate = strings.TrimPrefix(candidate, "~/")
	case strings.HasPrefix(candidate, "~"), strings.HasPrefix(candidate, "/"):
		return "", false
	}
	rel := path.Clean(candidate)
	if rel == "." || rel == ".." || strings.HasPrefix(rel, "../") || strings.HasPrefix(rel, "/") ||
		strings.Count(rel, "/")+1 > MaxBrokeredPathElements {
		return "", false
	}
	return rel, true
}

// MCPConfigShape names the reader the MCP config at path needs.
func MCPConfigShape(p, connector string) string {
	lower := strings.ToLower(p)
	base := strings.ToLower(filepath.Base(p))
	switch {
	case aicatalog.NormalizeAIID(connector) == "amp" && (strings.HasSuffix(lower, ".json") || strings.HasSuffix(lower, ".jsonc")):
		return MCPShapeAmp
	case strings.HasSuffix(lower, ".toml"):
		return MCPShapeCodexTOML
	case strings.HasSuffix(lower, ".yaml") || strings.HasSuffix(lower, ".yml"):
		return MCPShapeHermesYAML
	case base == ".claude.json":
		return MCPShapeClaudeJSON
	case base == "settings.json" || base == "settings.local.json" || base == "settings.jsonc" ||
		base == "managed-settings.json":
		return MCPShapeSettings
	case base == "opencode.json" || base == "opencode.jsonc":
		return MCPShapeOpenCode
	case base == "claude_desktop_config.json":
		return MCPShapeClaudeDesktop
	case base == "openclaw.json":
		return MCPShapeOpenClaw
	case base == "config.json" && filepath.Base(filepath.Dir(p)) == ".zeptoclaw":
		return MCPShapeNestedServers
	default:
		return MCPShapeDotMCP
	}
}

// BrokeredMCPShape is the shape the brokered reader parses path as.
func BrokeredMCPShape(p, connector string) string {
	if strings.EqualFold(filepath.Base(p), ".claude.json") {
		return MCPShapeClaudeState
	}
	return MCPConfigShape(p, connector)
}

// ContainsUnicodeControl reports whether value contains any Unicode control rune.
func ContainsUnicodeControl(value string) bool {
	return strings.IndexFunc(value, unicode.IsControl) >= 0
}

// UserScanText reports whether value is within limit bytes and free of control chars.
func UserScanText(value string, limit int) bool {
	return len(value) <= limit && !ContainsUnicodeControl(value)
}

// SanitizeBasenameValue validates and cleans one filename or MCP server name.
func SanitizeBasenameValue(name string) string {
	name = strings.TrimSpace(name)
	if name == "" {
		return ""
	}
	if strings.ContainsAny(name, "/\\") {
		return ""
	}
	if ContainsUnicodeControl(name) {
		return ""
	}
	switch name {
	case ".DS_Store", "Thumbs.db", "desktop.ini":
		return ""
	}
	if len(name) > 255 {
		return ""
	}
	return name
}
