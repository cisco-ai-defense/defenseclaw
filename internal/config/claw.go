// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/agentpaths"
	"github.com/defenseclaw/defenseclaw/internal/claudecodepath"
	"github.com/defenseclaw/defenseclaw/internal/envvars"
	gatewayconnector "github.com/defenseclaw/defenseclaw/internal/gateway/connector/connectormeta"
	"github.com/defenseclaw/defenseclaw/internal/hermespath"
	"github.com/defenseclaw/defenseclaw/internal/jsonc"
	"github.com/defenseclaw/defenseclaw/internal/legacyconnector"
	"github.com/defenseclaw/defenseclaw/internal/managed"
	"github.com/defenseclaw/defenseclaw/internal/pathidentity"
	"github.com/defenseclaw/defenseclaw/internal/processutil"
	"github.com/defenseclaw/defenseclaw/internal/winpath"
	toml "github.com/pelletier/go-toml/v2"
)

func tomlUnmarshal(data []byte, v any) error { return toml.Unmarshal(data, v) }

// openclawConfig represents the structure of openclaw.json.
type openclawConfig struct {
	Agents struct {
		Defaults struct {
			Workspace string `json:"workspace"`
		} `json:"defaults"`
	} `json:"agents"`
	Skills struct {
		Load struct {
			ExtraDirs []string `json:"extraDirs"`
		} `json:"load"`
	} `json:"skills"`
}

// MCPServerEntry represents a single MCP server from openclaw.json mcp.servers.
type MCPServerEntry struct {
	Name             string            `json:"name"`
	Command          string            `json:"command,omitempty"`
	Args             []string          `json:"args,omitempty"`
	Env              map[string]string `json:"env,omitempty"`
	CWD              string            `json:"cwd,omitempty"`
	URL              string            `json:"url,omitempty"`
	Transport        string            `json:"transport,omitempty"`
	Headers          map[string]string `json:"headers,omitempty"`
	AuthProviderType string            `json:"authProviderType,omitempty"`
	OAuth            map[string]any    `json:"oauth,omitempty"`
	Disabled         bool              `json:"disabled,omitempty"`
	DisabledTools    []string          `json:"disabledTools,omitempty"`
	Source           string            `json:"source,omitempty"`
	SourceScope      string            `json:"source_scope,omitempty"`
	TrustRequired    bool              `json:"trust_required,omitempty"`
	Bundled          bool              `json:"bundled,omitempty"`
	// Connector is the connector whose registry listed the server when a
	// managed gateway reads several users' registries (never serialized).
	Connector string `json:"-"`
	// Home is the user home a managed gateway read the server from (never
	// serialized). Two users, or two connectors of one user, may each list a
	// server under the same name.
	Home string `json:"-"`
	// Project is the project folder whose local or .mcp.json scope lists
	// the server (never serialized); empty for a user-scope server.
	Project string `json:"-"`
	// RunAsSID is the Windows account whose own token starts the server for
	// an admission scan on a managed Windows gateway: the hook enumerator
	// published the server for that enrolled user, and starts it as the user
	// (#1164). Only the gateway sets it, for servers it read from the
	// enumerator record (never serialized), so no configuration file a user
	// writes can name an account.
	RunAsSID string `json:"-"`
	// LocalRefusal is the scanner verdict on the complete definition of a
	// local server (a mcplocal class), set when the entry is a bounded claim
	// of a hook that read the complete one (never serialized). Empty when the
	// entry is the complete definition and is judged as it stands.
	LocalRefusal string `json:"-"`
	// ArgsCut marks an entry whose Args are the start of a longer list (a
	// bounded hook claim); an exact allow of the complete argument list does
	// not match it (never serialized).
	ArgsCut bool `json:"-"`
	// Fingerprint is a digest of the complete definition (headers and
	// environment included), set where an entry is kept without them so that
	// two kept entries that differ only there stay two definitions (never
	// serialized, never a secret value).
	Fingerprint string `json:"-"`

	// codexBuiltinShape records an exact parser-level match before the caller
	// proves that the table came from a user-scope Codex config. It is never
	// serialized and must not be treated as provenance on its own.
	codexBuiltinShape bool
}

// expandPath expands ~ to home directory.
func expandPath(path string) string {
	if strings.HasPrefix(path, "~/") {
		if h, err := os.UserHomeDir(); err == nil {
			return filepath.Join(h, path[2:])
		}
	}
	return path
}

// readGatewayMCPFile keeps native connector readers on the same profile
// boundary as gateway scans. The guard is a no-op outside the Windows
// LocalSystem gateway.
func readGatewayMCPFile(path string) ([]byte, error) {
	if err := managed.RequireWindowsGatewayPathOutsideUserProfiles(path); err != nil {
		return nil, err
	}
	return os.ReadFile(path)
}

// readOpenclawConfig reads and parses the openclaw.json config file.
func readOpenclawConfig(configFile string) (*openclawConfig, error) {
	path := expandPath(configFile)
	data, err := readGatewayMCPFile(path)
	if err != nil {
		return nil, err
	}

	// OpenClaw reads openclaw.json as JSON5, so a file it runs on must not
	// read as empty here (GAP-0846).
	var oc openclawConfig
	if err := json.Unmarshal(jsonc.JSON5ToJSON(data), &oc); err != nil {
		return nil, err
	}
	return &oc, nil
}

// activeConnector returns the resolved connector name for this config.
// Precedence: explicit guardrail.connector → roster (favoring claw.mode when
// present) → claw.mode without a roster.
// An unconfigured install has no active connector.
//
// This is the single decision point for "which agent framework is this
// sidecar running against?" — every polymorphic reader (SkillDirs,
// PluginDirs, ReadMCPServers) goes through it so a future connector
// is wired in by adding one switch arm, not by editing N call sites.
func (c *Config) activeConnector() string {
	if c == nil || !c.HasConnectorConfigured() {
		return ""
	}
	if name := strings.TrimSpace(c.Guardrail.Connector); name != "" {
		return normalizeConnectorKey(name)
	}
	if roster := c.rosterConnectorNames(); len(roster) > 0 {
		return rosterPrimary(roster, c.Claw.Mode)
	}
	if mode := strings.TrimSpace(string(c.Claw.Mode)); mode != "" {
		return normalizeConnectorKey(mode)
	}
	return ""
}

// rosterPrimary is the connector a roster resolves to when no
// guardrail.connector names one: claw.mode when the roster lists it, else the
// first name in sorted order. roster is normalized and sorted
// (rosterConnectorNames). The Python Config.active_connector follows the same
// rule; test/testdata/active-connectors.json pins both (GAP-0707).
func rosterPrimary(roster []string, mode ClawMode) string {
	want := normalizeConnectorKey(string(mode))
	for _, name := range roster {
		if name == want {
			return want
		}
	}
	return roster[0]
}

// migrateConnectorSelection settles the connector fields a load reads from. A
// roster with no guardrail.connector boots the connector claw.mode names when
// the roster lists it (rosterPrimary), as the Python CLI does (GAP-0707).
// until 1.1: a retired singular connector, and every Secure Client config,
// keep the first sorted roster key that dropRetiredConnectorSettings picks;
// Secure Client selection does not change.
func migrateConnectorSelection(cfg *Config, secureClient bool) {
	unnamed := strings.TrimSpace(cfg.Guardrail.Connector) == ""
	migrateLegacyConnectorIDs(cfg)
	dropRetiredConnectorSettings(cfg)
	if unnamed && !secureClient {
		if roster := cfg.rosterConnectorNames(); len(roster) > 0 {
			cfg.Guardrail.Connector = rosterPrimary(roster, cfg.Claw.Mode)
		}
	}
	canonicalizeConnectorSelection(cfg)
}

// activeConnectors returns the configured connector roster for this config, in
// deterministic (sorted) order. Unlike activeConnector(), this plural list is
// a roster surface: an unconfigured install returns an empty slice.
func (c *Config) activeConnectors() []string {
	if c == nil || !c.HasConnectorConfigured() {
		return nil
	}
	if names := c.rosterConnectorNames(); len(names) > 0 {
		return names
	}
	return []string{c.activeConnector()}
}

// GuardrailBootSet is the one decision the gateway boot makes from the roster.
// multi is true when more than one connector is listed under
// guardrail.connectors, enabled or not: the shared (multi-connector) boot runs
// then and the single-connector boot does not. enabled and disabled split the
// listed connectors by guardrail.connectors.<name>.enabled; enabled is what the
// shared boot sets up, and a proxy connector in it makes that boot fail.
// The Python config set check (cmd_config._check_guardrail_connector_roster)
// refuses the files this decision cannot boot; test/testdata/active-connectors.json
// pins both sides to the same cases.
func (c *Config) GuardrailBootSet() (multi bool, enabled, disabled []string) {
	configured := c.ActiveConnectors()
	for _, name := range configured {
		if c.Guardrail.EffectiveEnabled(strings.ToLower(strings.TrimSpace(name))) {
			enabled = append(enabled, name)
		} else {
			disabled = append(disabled, name)
		}
	}
	return len(configured) > 1, enabled, disabled
}

func (c *Config) rosterConnectorNames() []string {
	if c == nil {
		return nil
	}
	names := make([]string, 0, len(c.Guardrail.Connectors))
	seen := make(map[string]struct{}, len(c.Guardrail.Connectors))
	for name := range c.Guardrail.Connectors {
		if normalized := normalizeConnectorKey(name); normalized != "" {
			if _, ok := seen[normalized]; ok {
				continue
			}
			seen[normalized] = struct{}{}
			names = append(names, normalized)
		}
	}
	sort.Strings(names)
	return names
}

// HasConnectorConfigured reports whether this config selects at least one
// connector. It is the Go mirror of Python's Config.has_connector_configured()
// (mcp.md M1, the phantom-openclaw root) and distinguishes an unconfigured
// install from a configured connector or a legacy remote OpenClaw fleet.
//
// Both connector resolvers use this helper so a zero-config install selects
// neither an agent nor its on-disk paths.
//
// A claw.mode that only implies OpenClaw, loaded with a loopback gateway
// and no local OpenClaw (openClawNotInstalled), counts as unconfigured, as
// init --connector none does. A remote fleet host keeps the legacy connector.
func (c *Config) HasConnectorConfigured() bool {
	if c == nil {
		return false
	}
	if len(c.Guardrail.Connectors) > 0 {
		for name := range c.Guardrail.Connectors {
			if normalizeConnectorKey(name) != "" {
				return true
			}
		}
	}
	if strings.TrimSpace(c.Guardrail.Connector) != "" {
		return true
	}
	// A claw.mode that only implies an OpenClaw the machine does not have
	// configures nothing (GAP-0568): watching its folders would create
	// ~/.openclaw, and status would name an agent that is not there.
	return strings.TrimSpace(string(c.Claw.Mode)) != "" && (!c.openClawNotInstalled || !c.OpenClawOnlyImplied())
}

// ActiveConnectors returns the full resolved set of connector names
// (sorted) for external packages — notably the gateway boot loop and the
// TUI — that need to enumerate every active connector rather than just
// the primary one.
func (c *Config) ActiveConnectors() []string {
	return c.activeConnectors()
}

// PrimaryConnector is the one connector the config names as primary
// (guardrail.connector, else the roster's primary, else claw.mode), or ""
// for an install with no connector configured. A command that has to name
// one connector without being given one (`defenseclaw sandbox status`'s
// reason sandboxes are off) asks a managed policy view for this one.
func (c *Config) PrimaryConnector() string {
	return c.activeConnector()
}

// ReadMCPServers returns the MCP servers for the active connector.
// When guardrail.connector is set, it dispatches to the connector-specific
// reader. An unconfigured install reads no agent state.
func (c *Config) ReadMCPServers() ([]MCPServerEntry, error) {
	return c.ReadMCPServersForConnector(c.activeConnector())
}

// ReadMCPServersForConnector returns MCP servers for a specific connector.
func (c *Config) ReadMCPServersForConnector(connector string) ([]MCPServerEntry, error) {
	workspaceDir := ""
	if c != nil {
		workspaceDir = c.ConnectorWorkspaceDir()
	}
	return c.readMCPServersForConnectorIn(connector, workspaceDir)
}

// ReadMCPServersForSnapshot is ReadMCPServersForConnector for an inventory
// snapshot, whose completeness its errors decide. err is the reader error
// of ReadMCPServersForConnector. pluginErr, for Cursor, Codex and Claude
// Code, names a plugin source that could not be read, which
// ReadMCPServersForConnector leaves out silently; any pluginErr makes the
// snapshot incomplete, even one that wraps fs.ErrNotExist (a plugin file
// removed while it was read).
func (c *Config) ReadMCPServersForSnapshot(connector string) (entries []MCPServerEntry, err, pluginErr error) {
	workspaceDir := ""
	if c != nil {
		workspaceDir = c.ConnectorWorkspaceDir()
	}
	switch normalizeConnectorKey(connector) {
	case "cursor":
		entries, pluginErr = readMCPServersCursorWithStatus(workspaceDir)
		return entries, nil, pluginErr
	case "codex":
		return readMCPServersCodexLayersWithPlugins(codexUserConfigPath(), workspaceDir, false)
	case "claudecode":
		entries, pluginErr = readMCPServersClaudeCodeWithStatus(workspaceDir)
		return entries, nil, pluginErr
	}
	entries, err = c.ReadMCPServersForConnector(connector)
	return entries, err, nil
}

// LookupMCPServerForConnector returns the connector's configured MCP server
// called name, read from the agent's working directory (when given) or the
// configured workspace. Runtime hooks carry only the server name; this gives
// the gateway the server's URL, command and transport so URL-pinned registry
// rules match at runtime the same way they do at admission (GAP-2488).
//
// The per-call lookups use the servers of every source that read and drop
// the reader's error: that error marks an inventory pass incomplete (#1406),
// and treating it as not-found let one malformed or oversized source, such
// as a .codex/config.toml a repository plants, hide the user's own servers
// from URL- and command-pinned rules at the hook (GAP-1692).
func (c *Config) LookupMCPServerForConnector(connector, workspaceDir, name string) (MCPServerEntry, bool) {
	name = strings.TrimSpace(name)
	if name == "" {
		return MCPServerEntry{}, false
	}
	workspaceDir = strings.TrimSpace(workspaceDir)
	if workspaceDir == "" && c != nil {
		workspaceDir = c.ConnectorWorkspaceDir()
	}
	entries := c.readMCPServersForLookup(connector, workspaceDir)
	for _, e := range entries {
		if e.Name == name {
			return e, true
		}
	}
	return MCPServerEntry{}, false
}

// LookupMCPServerUnderHome is LookupMCPServerForConnector for a user whose
// home is not this process's: a standalone gateway runs as a service
// account and answers the hooks of every user, so the server a hook names
// is the one that user's agent configures (GAP-0576). Claude Code and
// Codex are read; for other connectors ok is false.
func LookupMCPServerUnderHome(connector, home, workspaceDir, name string) (MCPServerEntry, bool) {
	name, home = strings.TrimSpace(name), strings.TrimSpace(home)
	if name == "" || !filepath.IsAbs(home) {
		return MCPServerEntry{}, false
	}
	var entries []MCPServerEntry
	switch normalizeConnectorKey(connector) {
	case "claudecode":
		entries = readMCPServersClaudeCodeAt(filepath.Join(home, ".claude.json"),
			filepath.Join(home, ".claude", "settings.json"), workspaceDir)
		if entry, ok := lookupMCPToolServer(connector, entries, name); ok {
			return entry, true
		}
		return lookupClaudePluginMCPServer(filepath.Join(home, ".claude"), name)
	case "codex":
		entries, _ = readMCPServersCodexAt(filepath.Join(home, ".codex", "config.toml"), workspaceDir)
	default:
		return MCPServerEntry{}, false
	}
	return lookupMCPToolServer(connector, entries, name)
}

// LookupMCPToolServerForConnector is LookupMCPServerForConnector for the
// server name a tool call carries, which an agent may have rewritten from
// the configured name (MCPToolServerName). The standalone hooks and gateway
// use it; Secure Client keeps the exact lookup of main (issue #1092).
func (c *Config) LookupMCPToolServerForConnector(connector, workspaceDir, name string) (MCPServerEntry, bool) {
	name = strings.TrimSpace(name)
	if name == "" {
		return MCPServerEntry{}, false
	}
	workspaceDir = strings.TrimSpace(workspaceDir)
	if workspaceDir == "" && c != nil {
		workspaceDir = c.ConnectorWorkspaceDir()
	}
	entries := c.readMCPServersForLookup(connector, workspaceDir)
	if entry, ok := lookupMCPToolServer(connector, entries, name); ok {
		return entry, true
	}
	if normalizeConnectorKey(connector) == "claudecode" && (c == nil || !c.SecureClientIntegration()) {
		// A server a plugin bundles (GAP-1191).
		return lookupClaudePluginMCPServer(connectorEnvHome("CLAUDE_CONFIG_DIR", ".claude"), name)
	}
	return MCPServerEntry{}, false
}

// CodexMCPToolServerAmbiguous reports whether the caller's effective Codex
// configuration has distinct server names that produce the same hook tool
// segment. A hook without an explicit server name cannot distinguish them.
func (c *Config) CodexMCPToolServerAmbiguous(workspaceDir, toolServer string) bool {
	workspaceDir = strings.TrimSpace(workspaceDir)
	if workspaceDir == "" && c != nil {
		workspaceDir = c.ConnectorWorkspaceDir()
	}
	return codexMCPToolServerAmbiguous(c.readMCPServersForLookup("codex", workspaceDir), toolServer)
}

// CodexMCPToolServerAmbiguousUnderHome uses the managed caller's Codex
// configuration instead of the gateway service account's configuration.
func CodexMCPToolServerAmbiguousUnderHome(home, workspaceDir, toolServer string) bool {
	home = strings.TrimSpace(home)
	if !filepath.IsAbs(home) {
		return false
	}
	entries, _ := readMCPServersCodexAt(filepath.Join(home, ".codex", "config.toml"), workspaceDir)
	return codexMCPToolServerAmbiguous(entries, toolServer)
}

func codexMCPToolServerAmbiguous(entries []MCPServerEntry, toolServer string) bool {
	toolServer = strings.TrimSpace(toolServer)
	if toolServer == "" {
		return false
	}
	first := ""
	for _, entry := range entries {
		if MCPToolServerName("codex", entry.Name) != toolServer {
			continue
		}
		if first != "" && first != entry.Name {
			return true
		}
		first = entry.Name
	}
	return false
}

// MCPToolServerName is the server segment an agent puts in the MCP tool
// names its hooks see (mcp__<server>__<tool>). Codex turns every character
// other than an ASCII letter, digit or underscore into "_", so a server
// configured as acme-notes reaches the hook as acme_notes (GAP-0939); Claude
// Code keeps "-" as well. Other connectors keep the name.
func MCPToolServerName(connector, name string) string {
	var keepDash bool
	switch normalizeConnectorKey(connector) {
	case "codex":
	case "claudecode":
		keepDash = true
	default:
		return name
	}
	return strings.Map(func(r rune) rune {
		if r == '_' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || keepDash && r == '-' {
			return r
		}
		return '_'
	}, name)
}

// SameMCPToolServer reports whether a tool call's server name, as the
// connector's hook sees it, names the configured server.
func SameMCPToolServer(connector, configured, toolServer string) bool {
	configured, toolServer = strings.TrimSpace(configured), strings.TrimSpace(toolServer)
	if configured == "" || toolServer == "" {
		return false
	}
	return configured == toolServer || MCPToolServerName(connector, configured) == toolServer
}

// lookupMCPToolServer finds the entry a tool call's server name names: the
// exact name, or else the one configured name whose tool-name form it is.
// Two names with the same form are ambiguous and match neither, so the call
// keeps the name it came with and an approval never moves between them.
func lookupMCPToolServer(connector string, entries []MCPServerEntry, name string) (MCPServerEntry, bool) {
	for _, entry := range entries {
		if entry.Name == name {
			return entry, true
		}
	}
	var found MCPServerEntry
	for _, entry := range entries {
		if !SameMCPToolServer(connector, entry.Name, name) {
			continue
		}
		if found.Name != "" && found.Name != entry.Name {
			return MCPServerEntry{}, false
		}
		if found.Name == "" {
			found = entry
		}
	}
	return found, found.Name != ""
}

// readMCPServersForLookup is the server list a per-call lookup reads. Codex
// is read as a session runs it (readMCPServersCodexLayers effectiveOnly): a
// project layer the user config does not trust is left out, so a planted
// .codex/config.toml cannot shadow the user's server of that name, and a
// trusted layer DefenseClaw cannot read (a symlink, too large, unstable)
// ends the list, so a name it may define is unproven rather than resolved to
// the user layer's server of that name (rel-1-0-10:GAP-1693). The reader's
// error is dropped (GAP-1692). Secure Client keeps main (issue #1092).
func (c *Config) readMCPServersForLookup(connector, workspaceDir string) []MCPServerEntry {
	if normalizeConnectorKey(connector) == "codex" && (c == nil || !c.SecureClientIntegration()) {
		entries, _ := readMCPServersCodexLayers(codexUserConfigPath(), workspaceDir, true)
		return entries
	}
	entries, _ := c.readMCPServersForConnectorIn(connector, workspaceDir)
	return entries
}

func (c *Config) readMCPServersForConnectorIn(connector, workspaceDir string) ([]MCPServerEntry, error) {
	switch normalizeConnectorKey(connector) {
	case "":
		return nil, nil
	case "claudecode":
		return readMCPServersClaudeCode(workspaceDir)
	case "codex":
		return readMCPServersCodex(workspaceDir)
	case "zeptoclaw":
		return readMCPServersZeptoClaw(workspaceDir)
	case "hermes":
		return readMCPServersHermes()
	case "cursor":
		return readMCPServersCursor(workspaceDir)
	case "kiro":
		return readMCPServersKiro(workspaceDir)
	case "devin":
		return readMCPServersDevin(workspaceDir)
	case "copilot":
		return readMCPServersCopilot(workspaceDir)
	case "opencode":
		return readMCPServersOpenCode(workspaceDir)
	case "amp":
		return readMCPServersAMP(workspaceDir)
	case "antigravity":
		return readMCPServersAntigravity(workspaceDir)
	case "openclaw":
		if c == nil {
			return nil, nil
		}
		// The openclaw.json of claw.home_dir (rel-1-0-10 REVIEW-6 P2-2).
		return readMCPServersOpenClaw(c.OpenClawConfigPath(), c.openClawCLIReadsThisHome())
	default:
		return nil, nil
	}
}

// ReadWatchedMCPServers returns the MCP servers the install watcher admits
// and rescans: every scope of each connector, tagged with the connector. For
// Claude Code that adds every project ~/.claude.json knows, with the servers
// 'claude mcp add' stored for it (local scope) and its .mcp.json (project
// scope), each tagged with the project: the gateway has no working folder,
// so these were never scanned (GAP-0405).
func (c *Config) ReadWatchedMCPServers(connectors []string) ([]MCPServerEntry, error) {
	var out []MCPServerEntry
	var firstErr error
	for _, name := range connectors {
		entries, err := c.ReadMCPServersForConnector(name)
		if err != nil && firstErr == nil {
			firstErr = err
		}
		for _, entry := range entries {
			entry.Connector = normalizeConnectorKey(name)
			if WatcherAdmitsMCPServer(entry) {
				out = append(out, entry)
			}
		}
		if normalizeConnectorKey(name) == "claudecode" {
			for _, entry := range claudeCodeProjectMCPServers() {
				if WatcherAdmitsMCPServer(entry) {
					out = append(out, entry)
				}
			}
		}
	}
	if len(out) == 0 && firstErr != nil {
		return nil, firstErr
	}
	return out, nil
}

// WatcherAdmitsMCPServer reports whether the install watcher scans entry
// before its tool calls run. A server its agent does not start (Disabled)
// is admitted once it is turned on, as a new one. A Claude Code plugin
// server is inventory only: it is listed and its tool calls are decided by
// asset policy, but no admission waits on its scan.
func WatcherAdmitsMCPServer(entry MCPServerEntry) bool {
	if entry.Disabled {
		return false
	}
	return normalizeConnectorKey(entry.Connector) != "claudecode" || entry.SourceScope != "plugin"
}

// claudeCodeProjectMCPServers lists, for each project in the Claude Code
// state file, the local-scope servers stored there and the project .mcp.json.
func claudeCodeProjectMCPServers() []MCPServerEntry {
	data, err := readGatewayMCPFile(claudeCodeMCPStatePath())
	if err != nil {
		return nil
	}
	var state map[string]any
	if json.Unmarshal(data, &state) != nil {
		return nil
	}
	servers, _ := claudeStateProjectServers(state, func(project string) ([]byte, error) {
		return readGatewayMCPFile(filepath.Join(project, ".mcp.json"))
	}, false)
	return servers
}

// MCPFileParseError is an MCP server file that the managed Windows
// enumerator found but could not parse: the servers it lists are unknown,
// so none of the user's servers may be taken as the complete list.
type MCPFileParseError struct {
	Path string
	Err  error
}

func (e *MCPFileParseError) Error() string { return fmt.Sprintf("parse %s: %v", e.Path, e.Err) }

func (e *MCPFileParseError) Unwrap() error { return e.Err }

// utf8BOM leads a file some Windows editors save; JSON has none.
var utf8BOM = []byte("\xef\xbb\xbf")

// ClaudeStateMCPServers lists the MCP servers a Claude Code state file
// (~/.claude.json) names: the user scope, the local scope of each project,
// and the .mcp.json of each project, which readProjectMCP returns (nil skips
// them). Entries are tagged claudecode; project servers carry their project.
// The managed Windows enumerator, which runs as LocalSystem, reads the state
// file for the gateway service, whose account cannot read it (GAP-0424).
//
// It is strict: a server list that does not parse (a .mcp.json that is not
// JSON, a server whose fields have the wrong type) is an error, never an
// empty list, so the enumerator records the user's state as unreadable and
// the gateway refuses that user's servers instead of leaving one out of
// admission (GAP-0219). A .mcp.json error is an *MCPFileParseError naming
// the file. A UTF-8 byte order mark is ignored.
func ClaudeStateMCPServers(data []byte, readProjectMCP func(project string) ([]byte, error)) ([]MCPServerEntry, error) {
	var state map[string]any
	if err := json.Unmarshal(bytes.TrimPrefix(data, utf8BOM), &state); err != nil {
		return nil, err
	}
	user, err := strictMCPServersAt(state, "mcpServers")
	if err != nil {
		return nil, fmt.Errorf("parse the user-scope mcpServers: %w", err)
	}
	out := make([]MCPServerEntry, 0, len(user))
	for _, entry := range user {
		entry.Connector = "claudecode"
		out = append(out, entry)
	}
	projects, err := claudeStateProjectServers(state, readProjectMCP, true)
	if err != nil {
		return nil, err
	}
	return append(out, projects...), nil
}

// strictMCPServersAt parses the server map (or array) at doc[key]; a
// missing key is no servers, anything that does not parse is an error.
func strictMCPServersAt(doc map[string]any, key string) ([]MCPServerEntry, error) {
	value, ok := doc[key]
	if !ok || value == nil {
		return nil, nil
	}
	data, err := json.Marshal(value)
	if err != nil {
		return nil, err
	}
	var parsed []MCPServerEntry
	switch trimmed := bytes.TrimSpace(data); {
	case len(trimmed) == 0:
		return nil, nil
	case trimmed[0] == '{':
		parsed, err = parseMCPServersJSON(trimmed)
	case trimmed[0] == '[':
		parsed, err = parseMCPServersJSONArray(trimmed)
	default:
		return nil, fmt.Errorf("%s is not a list of servers", key)
	}
	if err != nil {
		return nil, err
	}
	return dedupMCPEntries(parsed), nil
}

// strictDotMCPServers parses an .mcp.json document strictly. A file of
// whitespace only lists no servers.
func strictDotMCPServers(data []byte) ([]MCPServerEntry, error) {
	data = bytes.TrimSpace(bytes.TrimPrefix(data, utf8BOM))
	if len(data) == 0 {
		return nil, nil
	}
	var raw map[string]any
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, err
	}
	if _, ok := raw["mcpServers"]; ok {
		return strictMCPServersAt(raw, "mcpServers")
	}
	return strictMCPServersAt(map[string]any{"mcpServers": raw}, "mcpServers")
}

// claudeStateProjectServers lists the local-scope and .mcp.json servers of
// every project in a decoded Claude Code state file. strict makes a server
// list that does not parse an error (ClaudeStateMCPServers); otherwise it
// is skipped, as the per-user reader always did.
func claudeStateProjectServers(state map[string]any, readProjectMCP func(project string) ([]byte, error), strict bool) ([]MCPServerEntry, error) {
	projectStates, _ := state["projects"].(map[string]any)
	projects := make([]string, 0, len(projectStates))
	for project := range projectStates {
		if filepath.IsAbs(project) {
			projects = append(projects, project)
		}
	}
	sort.Strings(projects)
	var out []MCPServerEntry
	for _, project := range projects {
		if raw, ok := projectStates[project].(map[string]any); ok {
			var local []MCPServerEntry
			if strict {
				var err error
				if local, err = strictMCPServersAt(raw, "mcpServers"); err != nil {
					return nil, fmt.Errorf("parse the local-scope mcpServers of project %s: %w", project, err)
				}
			} else {
				local, _ = readMCPFromAnyPaths(raw, []string{"mcpServers"})
			}
			for _, entry := range local {
				entry.Connector, entry.Project, entry.SourceScope = "claudecode", filepath.Clean(project), "local"
				out = append(out, entry)
			}
		}
		if readProjectMCP == nil {
			continue
		}
		data, err := readProjectMCP(project)
		if err != nil {
			continue
		}
		var shared []MCPServerEntry
		if strict {
			if shared, err = strictDotMCPServers(data); err != nil {
				return nil, &MCPFileParseError{Path: filepath.Join(filepath.Clean(project), ".mcp.json"), Err: err}
			}
		} else if shared, err = parseDotMCPJSON(bytes.TrimPrefix(data, utf8BOM)); err != nil {
			continue
		}
		for _, entry := range shared {
			entry.Connector, entry.Project, entry.SourceScope = "claudecode", filepath.Clean(project), "project"
			out = append(out, entry)
		}
	}
	return out, nil
}

// ReadUserMCPServersForConnector returns a sandbox harness's user-scope MCP
// servers only: neither the workspace-local registry nor a project's
// (.mcp.json, .codex/config.toml). A sandbox brings the user's own servers
// along; a repository's servers are governed by the sandbox pack's
// mcp.project_servers. Only claudecode and codex run in sandboxes.
func ReadUserMCPServersForConnector(connector string) ([]MCPServerEntry, error) {
	switch normalizeConnectorKey(connector) {
	case "claudecode":
		return readMCPServersClaudeCode("")
	case "codex":
		return readMCPServersCodex("")
	default:
		return nil, fmt.Errorf("no user-scope MCP inventory for connector %q", connector)
	}
}

// openClawCLIReadsThisHome reports whether `openclaw config get`, run as this
// account, reads the OpenClaw home config.yaml names: the default home and
// not the separate-user layout. Otherwise the CLI answers for another tree.
func (c *Config) openClawCLIReadsThisHome() bool {
	if c == nil || c.OpenClawSeparateUser() {
		return false
	}
	return filepath.Clean(c.OpenClawHome()) == filepath.Clean(expandPath("~/.openclaw"))
}

func readMCPServersOpenClaw(configFile string, useCLI bool) ([]MCPServerEntry, error) {
	if err := managed.RequireWindowsGatewayPathOutsideUserProfiles(expandPath(configFile)); err != nil {
		return nil, err
	}
	if home, homeErr := os.UserHomeDir(); useCLI && (runtime.GOOS != "windows" ||
		(homeErr == nil && managed.RequireWindowsGatewayPathOutsideUserProfiles(home) == nil)) {
		entries, err := readMCPServersViaCLI()
		if err == nil {
			return entries, nil
		}
	}
	return readMCPServersFromFile(configFile)
}

// readMCPServersViaCLI asks the OpenClaw CLI for mcp.servers, bounded to
// 10 s, as a captured background process: on Windows with no console
// window (a gateway in the user session flashed one for every inventory
// pass and swallowed the keys typed meanwhile, rel-1-0-10 GAP-0056) and
// with the process tree ended at the deadline.
func readMCPServersViaCLI() ([]MCPServerEntry, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	stdout, _, err := processutil.OutputTree(processutil.CommandContext(ctx, "openclaw", "config", "get", "mcp.servers"), false)
	if err != nil {
		return nil, fmt.Errorf("config: openclaw config get mcp.servers: %w", err)
	}
	return parseMCPServersJSON(stdout)
}

func readMCPServersFromFile(configFile string) ([]MCPServerEntry, error) {
	path := expandPath(configFile)
	data, err := readGatewayMCPFile(path)
	if err != nil {
		return nil, fmt.Errorf("config: read %s: %w", path, err)
	}

	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("config: parse %s: %w", path, err)
	}

	mcpBlock, ok := raw["mcp"]
	if !ok {
		return nil, nil
	}

	var mcpObj map[string]json.RawMessage
	if err := json.Unmarshal(mcpBlock, &mcpObj); err != nil {
		return nil, fmt.Errorf("config: parse mcp block: %w", err)
	}

	serversBlock, ok := mcpObj["servers"]
	if !ok {
		return nil, nil
	}

	return parseMCPServersJSON(serversBlock)
}

func parseMCPServersJSON(data []byte) ([]MCPServerEntry, error) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return nil, nil
	}

	var servers map[string]struct {
		Command          string            `json:"command"`
		Args             []string          `json:"args"`
		Env              map[string]string `json:"env"`
		CWD              string            `json:"cwd"`
		ServerURL        string            `json:"serverUrl"`
		URL              string            `json:"url"`
		Transport        string            `json:"transport"`
		Headers          map[string]string `json:"headers"`
		AuthProviderType string            `json:"authProviderType"`
		OAuth            map[string]any    `json:"oauth"`
		Disabled         bool              `json:"disabled"`
		DisabledTools    []string          `json:"disabledTools"`
	}
	if err := json.Unmarshal(trimmed, &servers); err != nil {
		return nil, fmt.Errorf("config: parse mcp servers: %w", err)
	}

	entries := make([]MCPServerEntry, 0, len(servers))
	for name, s := range servers {
		url := s.ServerURL
		if url == "" {
			url = s.URL
		}
		entries = append(entries, MCPServerEntry{
			Name:             name,
			Command:          s.Command,
			Args:             s.Args,
			Env:              s.Env,
			CWD:              s.CWD,
			URL:              url,
			Transport:        s.Transport,
			Headers:          s.Headers,
			AuthProviderType: s.AuthProviderType,
			OAuth:            s.OAuth,
			Disabled:         s.Disabled,
			DisabledTools:    s.DisabledTools,
		})
	}
	return entries, nil
}

func parseMCPServersJSONArray(data []byte) ([]MCPServerEntry, error) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return nil, nil
	}

	var servers []struct {
		Name             string            `json:"name"`
		Command          string            `json:"command"`
		Args             []string          `json:"args"`
		Env              map[string]string `json:"env"`
		CWD              string            `json:"cwd"`
		ServerURL        string            `json:"serverUrl"`
		URL              string            `json:"url"`
		Transport        string            `json:"transport"`
		Headers          map[string]string `json:"headers"`
		AuthProviderType string            `json:"authProviderType"`
		OAuth            map[string]any    `json:"oauth"`
		Disabled         bool              `json:"disabled"`
		DisabledTools    []string          `json:"disabledTools"`
	}
	if err := json.Unmarshal(trimmed, &servers); err != nil {
		return nil, fmt.Errorf("config: parse mcp servers: %w", err)
	}

	entries := make([]MCPServerEntry, 0, len(servers))
	for _, s := range servers {
		if strings.TrimSpace(s.Name) == "" {
			continue
		}
		url := s.ServerURL
		if url == "" {
			url = s.URL
		}
		entries = append(entries, MCPServerEntry{
			Name:             s.Name,
			Command:          s.Command,
			Args:             s.Args,
			Env:              s.Env,
			CWD:              s.CWD,
			URL:              url,
			Transport:        s.Transport,
			Headers:          s.Headers,
			AuthProviderType: s.AuthProviderType,
			OAuth:            s.OAuth,
			Disabled:         s.Disabled,
			DisabledTools:    s.DisabledTools,
		})
	}
	return entries, nil
}

// ReadMCPFromDotMCPJSON is the exported wrapper around the internal
// `.mcp.json` reader so AI-discovery / signature-catalog callers can
// enumerate the servers declared inside a matched file without
// re-implementing the "wrapped in mcpServers vs bare map" fallback.
func ReadMCPFromDotMCPJSON(path string) ([]MCPServerEntry, error) {
	return readMCPFromDotMCPJSON(path)
}

// ReadMCPFromClaudeSettings is the exported wrapper around the
// Claude Code settings.json / .claude.json reader; input is a path to
// a JSON file with a top-level `mcpServers` map.
func ReadMCPFromClaudeSettings(path string) ([]MCPServerEntry, error) {
	return readMCPFromClaudeSettings(path)
}

// ReadMCPFromJSONCPaths reads the MCP servers found at each key chain of
// paths in a JSON or JSONC file (union). AI discovery uses it for the agent
// files whose servers are not a top-level mcpServers map: Amp's
// amp.mcpServers and ZeptoClaw's mcp.servers (GAP-1062). OpenClaw's file is
// JSON5 and has its own reader, ReadMCPFromOpenClawConfig.
func ReadMCPFromJSONCPaths(path string, paths ...[]string) ([]MCPServerEntry, error) {
	data, err := readMCPConfigFile(path, maxMCPConfigFileBytes)
	if err != nil {
		return nil, err
	}
	return ParseMCPFromJSONCPaths(data, paths...)
}

// ReadMCPFromOpenClawConfig reads the MCP servers of one openclaw.json, a
// JSON5 file (GAP-0907). AI discovery and the gateway inventory use it so a
// file OpenClaw runs on lists the same servers here.
func ReadMCPFromOpenClawConfig(path string) ([]MCPServerEntry, error) {
	data, err := readMCPConfigFile(path, maxMCPConfigFileBytes)
	if err != nil {
		return nil, err
	}
	return ParseMCPFromOpenClawConfig(data)
}

// ReadMCPFromCodexConfigTOML is the exported wrapper around the
// Codex `~/.codex/config.toml` reader for callers that need to
// enumerate mcp_servers entries out of a TOML file.
func ReadMCPFromCodexConfigTOML(path string) ([]MCPServerEntry, error) {
	return readMCPFromCodexConfigTOML(path)
}

// ReadMCPFromYAMLPath is the exported wrapper around readMCPFromYAMLPath;
// each `paths` argument is a JSON-pointer-style chain of keys to walk
// (e.g. `[]string{"mcp", "servers"}`).
func ReadMCPFromYAMLPath(path string, paths ...[]string) ([]MCPServerEntry, error) {
	return readMCPFromYAMLPath(path, paths...)
}

func workspaceSkillsDir(homeDir string, oc *openclawConfig) string {
	workspace := filepath.Join(homeDir, "workspace")
	if oc != nil && oc.Agents.Defaults.Workspace != "" {
		workspace = expandPath(oc.Agents.Defaults.Workspace)
	}
	return filepath.Join(workspace, "skills")
}

// skillDirsOpenClaw returns the OpenClaw-specific skill directory list.
// Kept private so SkillDirsForConnector's "openclaw" / default branch
// can call it without re-entering the polymorphic SkillDirs() dispatcher.
func (c *Config) skillDirsOpenClaw() []string {
	// claw.home_dir and the openclaw.json that follows it (REVIEW-6 P2-2).
	homeDir := c.OpenClawHome()
	var dirs []string

	if oc, err := readOpenclawConfig(c.OpenClawConfigPath()); err == nil {
		dirs = append(dirs, workspaceSkillsDir(homeDir, oc))
		for _, d := range oc.Skills.Load.ExtraDirs {
			dirs = append(dirs, expandPath(d))
		}
	} else {
		dirs = append(dirs, workspaceSkillsDir(homeDir, nil))
	}

	dirs = append(dirs, filepath.Join(homeDir, "skills"))

	return dedup(dirs)
}

// pluginDirsOpenClaw returns the OpenClaw-specific plugin (extension) dirs.
// Private for the same reason as skillDirsOpenClaw — avoids recursion when
// PluginDirsForConnector falls into its default arm.
func (c *Config) pluginDirsOpenClaw() []string {
	homeDir := c.OpenClawHome()
	return []string{filepath.Join(homeDir, "extensions")}
}

// SkillDirs returns the skill directories for the active connector.
//
// Dispatches via activeConnector(); with no connector configured, it returns
// no agent paths.
func (c *Config) SkillDirs() []string {
	return c.SkillDirsForConnector(c.activeConnector())
}

// PluginDirs returns the plugin directories for the active connector.
//
// Dispatches via activeConnector(); with no connector configured, it returns
// no agent paths.
func (c *Config) PluginDirs() []string {
	return c.PluginDirsForConnector(c.activeConnector())
}

// InstalledSkillCandidates returns possible on-disk paths for a named skill,
// ordered by the claw mode's resolution priority.
func (c *Config) InstalledSkillCandidates(skillName string) []string {
	name := skillName
	if strings.Contains(name, "/") {
		parts := strings.SplitN(name, "/", 2)
		name = parts[len(parts)-1]
	}
	name = strings.TrimPrefix(name, "@")

	dirs := c.SkillDirs()
	candidates := make([]string, 0, len(dirs))
	for _, dir := range dirs {
		candidates = append(candidates, filepath.Join(dir, name))
	}
	return candidates
}

// OpenClawHome is the OpenClaw home the connector patches: claw.home_dir
// with "~/" expanded, ~/.openclaw when unset.
func (c *Config) OpenClawHome() string {
	home := ""
	if c != nil {
		home = strings.TrimSpace(c.Claw.HomeDir)
	}
	if home == "" {
		home = "~/.openclaw"
	}
	return filepath.Clean(expandPath(home))
}

// OpenClawConfigPath is the openclaw.json the connector patches:
// claw.config_file, else <claw.home_dir>/openclaw.json. A config_file still at
// its default (~/.openclaw/openclaw.json) while home_dir names another home
// follows home_dir, because only home_dir was moved.
func (c *Config) OpenClawConfigPath() string {
	home := c.OpenClawHome()
	inHome := filepath.Join(home, "openclaw.json")
	configFile := ""
	if c != nil {
		configFile = strings.TrimSpace(c.Claw.ConfigFile)
	}
	if configFile == "" {
		return inHome
	}
	configFile = filepath.Clean(expandPath(configFile))
	defaultHome := filepath.Clean(expandPath("~/.openclaw"))
	if configFile == filepath.Join(defaultHome, "openclaw.json") && home != defaultHome {
		return inHome
	}
	return configFile
}

// OpenClawConfigCandidates returns the openclaw.json paths whose presence
// marks OpenClaw as set up on this machine: claw.config_file and
// <claw.home_dir>/openclaw.json, with "~/" expanded and duplicates removed.
// With both keys empty it falls back to the loader default
// ~/.openclaw/openclaw.json. OpenClaw writes this file when it is onboarded,
// and its own gateway cannot start without it. Mirrors
// openclaw_presence.openclaw_config_candidates in the Python CLI.
func (c *Config) OpenClawConfigCandidates() []string {
	configFile, homeDir := "", ""
	if c != nil {
		configFile = strings.TrimSpace(c.Claw.ConfigFile)
		homeDir = strings.TrimSpace(c.Claw.HomeDir)
	}
	if configFile == "" && homeDir == "" {
		configFile = "~/.openclaw/openclaw.json"
	}
	raw := []string{configFile}
	if homeDir != "" {
		raw = append(raw, filepath.Join(expandPath(homeDir), "openclaw.json"))
	}
	out := make([]string, 0, len(raw))
	seen := make(map[string]struct{}, len(raw))
	for _, candidate := range raw {
		if candidate == "" {
			continue
		}
		candidate = filepath.Clean(expandPath(candidate))
		if _, ok := seen[candidate]; ok {
			continue
		}
		seen[candidate] = struct{}{}
		out = append(out, candidate)
	}
	return out
}

// OpenClawOnlyImplied reports whether only claw.mode names OpenClaw:
// guardrail.connector and the connector roster are empty, so "openclaw"
// comes from the claw.mode default (the loader default
// when config.yaml has no claw block, and what init wrote before 1.0.4) or a
// leftover of it. setup openclaw pins guardrail.connector. Mirrors
// openclaw_presence.openclaw_only_implied in the Python CLI.
func (c *Config) OpenClawOnlyImplied() bool {
	if c == nil || strings.TrimSpace(c.Guardrail.Connector) != "" || len(c.Guardrail.Connectors) > 0 {
		return false
	}
	return strings.EqualFold(strings.TrimSpace(string(c.Claw.Mode)), "openclaw")
}

// OpenClawImpliedButNotInstalled reports when the loader and fleet gateway
// should treat a defaulted OpenClaw connector as absent. An explicit fleet
// enabled mode keeps the connector, including for a loopback host without
// OpenClaw installed locally. A disabled mode has no fleet link even with a
// remote host. Mirrors openclaw_implied_but_not_installed in the CLI.
func (c *Config) OpenClawImpliedButNotInstalled() bool {
	if c == nil {
		return false
	}
	mode := strings.ToLower(strings.TrimSpace(c.Gateway.FleetMode))
	switch mode {
	case "", "auto":
		if host := strings.TrimSpace(c.Gateway.Host); host != "" && !isLoopbackListenerHost(host) {
			return false
		}
	case "disabled", "off", "false", "0": // Viper decodes unquoted YAML false as "0".
	default:
		return false
	}
	return c.OpenClawOnlyImplied() && !c.OpenClawInstalled()
}

// OpenClawInstalled reports whether an openclaw.json candidate exists or an
// openclaw binary is found. A stat error other than "does not exist" (for
// example a permission error) counts as present. Mirrors
// openclaw_presence.openclaw_installed in the Python CLI.
func (c *Config) OpenClawInstalled() bool {
	for _, path := range c.OpenClawConfigCandidates() {
		if _, err := os.Stat(path); err == nil || !errors.Is(err, fs.ErrNotExist) {
			return true
		}
	}
	return OpenClawBinaryInstalled()
}

// OpenClawBinaryInstalled reports whether an openclaw executable is on PATH or
// in one of the npm/Homebrew locations a daemon started without the login
// shell's PATH would miss. Mirrors openclaw_presence.openclaw_binary_installed
// in the Python CLI. A variable so tests do not depend on the host's PATH.
var OpenClawBinaryInstalled = func() bool {
	if _, err := exec.LookPath("openclaw"); err == nil {
		return true
	}
	for _, path := range openClawBinaryFallbacks() {
		if info, err := os.Stat(path); err == nil && !info.IsDir() {
			return true
		}
	}
	return false
}

func openClawBinaryFallbacks() []string {
	paths := []string{"/usr/local/bin/openclaw", "/opt/homebrew/bin/openclaw"}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		paths = append(paths,
			filepath.Join(home, ".npm-global", "bin", "openclaw"),
			filepath.Join(home, ".local", "bin", "openclaw"),
		)
	}
	return paths
}

// CodexHomeRelocated reports whether the calling process runs Codex with a
// CODEX_HOME other than ~/.codex, so the config.toml it reads is not the one
// under the user's home (GAP-0686).
func CodexHomeRelocated() bool {
	if strings.TrimSpace(os.Getenv("CODEX_HOME")) == "" {
		return false
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return true
	}
	return !strings.EqualFold(connectorEnvHome("CODEX_HOME", ".codex"), filepath.Join(home, ".codex"))
}

func connectorEnvHome(variable, defaultDir string) string {
	home, _ := os.UserHomeDir()
	return connectorEnvHomeForAccount(variable, defaultDir, home)
}

// connectorEnvHomeForAccount uses the account home captured before a
// Secure Client shell hook replaces its environment's HOME with scratch space.
func connectorEnvHomeForAccount(variable, defaultDir, accountHome string) string {
	if configured := strings.TrimSpace(os.Getenv(variable)); configured != "" {
		if relative, ok := strings.CutPrefix(configured, "~/"); ok && accountHome != "" {
			configured = filepath.Join(accountHome, relative)
		}
		if !filepath.IsAbs(configured) {
			if absolute, err := filepath.Abs(configured); err == nil {
				configured = absolute
			}
		}
		return filepath.Clean(configured)
	}
	return filepath.Join(accountHome, defaultDir)
}

// ConnectorWorkspaceDir returns the explicitly pinned project/workspace root
// for connectors whose hook or component surfaces are repository-scoped. Empty
// means "global/user scope"; the daemon must not infer a workspace from its
// own cwd because it usually starts from the DefenseClaw data directory.
func (c *Config) ConnectorWorkspaceDir() string {
	root := ""
	if c != nil {
		root = strings.TrimSpace(c.Claw.WorkspaceDir)
	}
	if root == "" {
		return ""
	}
	root = expandPath(root)
	if !filepath.IsAbs(root) {
		if abs, err := filepath.Abs(root); err == nil {
			root = abs
		}
	}
	return filepath.Clean(root)
}

// ConnectorHomeDir returns the conventional home/config root for a connector.
// OpenClaw uses the configured claw.home_dir; the hook-native connectors use
// the vendor paths their setup and discovery flows write/read.
func (c *Config) ConnectorHomeDir(connector string) string {
	home, _ := os.UserHomeDir()

	switch normalizeConnectorKey(connector) {
	case "claudecode":
		return connectorEnvHome("CLAUDE_CONFIG_DIR", ".claude")
	case "codex":
		return connectorEnvHome("CODEX_HOME", ".codex")
	case "zeptoclaw":
		return filepath.Join(home, ".zeptoclaw")
	case "hermes":
		return hermespath.HomeDir()
	case "cursor":
		return filepath.Join(home, ".cursor")
	case "devin":
		configHome, err := devinConfigHome()
		if err != nil {
			return ""
		}
		return configHome
	case "copilot":
		return filepath.Join(home, ".copilot")
	case "antigravity":
		// agy's marketing-facing install dir; matches
		// connector_paths.connector_home("antigravity") on the Python
		// side. Never fall through to OpenClaw's home_dir.
		return filepath.Join(home, ".gemini", "antigravity-cli")
	case "opencode":
		if configured := openCodeEnvPath(os.Getenv("OPENCODE_CONFIG_DIR"), c.ConnectorWorkspaceDir()); configured != "" {
			return configured
		}
		// OpenCode keeps its default config under ~/.config/opencode/
		// (XDG-style); matches connector_paths.connector_home("opencode").
		return filepath.Join(home, ".config", "opencode")
	case "amp":
		// Amp uses this same config home on macOS, Linux, and native
		// Windows (%USERPROFILE%\.config\amp).
		return filepath.Join(home, ".config", "amp")
	case "kiro":
		// Kiro IDE and Kiro CLI share ~/.kiro; matches
		// connector_paths.connector_home("kiro") on the Python side. It used to
		// fall through to OpenClaw's home_dir, so Kiro's agent identity was
		// keyed on ~/.openclaw.
		return filepath.Join(home, ".kiro")
	case "openclaw":
		if c == nil {
			return expandPath("~/.openclaw")
		}
		return expandPath(c.Claw.HomeDir)
	default:
		return ""
	}
}

// dedup removes duplicate paths while preserving order.
func dedup(paths []string) []string {
	seen := make(map[string]bool, len(paths))
	out := make([]string, 0, len(paths))
	for _, p := range paths {
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	return out
}

func dedupNonEmpty(paths []string) []string {
	seen := make(map[string]bool, len(paths))
	out := make([]string, 0, len(paths))
	for _, p := range paths {
		p = strings.TrimSpace(p)
		if p == "" || seen[p] {
			continue
		}
		seen[p] = true
		out = append(out, p)
	}
	return out
}

func workspaceJoin(workspace string, parts ...string) string {
	workspace = strings.TrimSpace(workspace)
	if workspace == "" {
		return ""
	}
	all := append([]string{workspace}, parts...)
	return filepath.Join(all...)
}

// SkillDirsForOpenClaw returns the skill directories for an OpenClaw
// installation rooted at homeDir. Used when no Config is available
// (early init paths, tests, fixed-mode fallbacks).
//
// This was previously named SkillDirsForMode(mode, home) but the
// `mode` argument was never honored — every code path used the
// OpenClaw layout regardless of the value passed. The rename makes
// the OpenClaw-only contract explicit; callers that need polymorphic
// dispatch should use Config.SkillDirsForConnector instead, which
// reads cfg.activeConnector() and dispatches correctly.
func SkillDirsForOpenClaw(homeDir string) []string {
	if homeDir == "" {
		homeDir = "~/.openclaw"
	}
	homeDir = expandPath(homeDir)

	configFile := filepath.Join(homeDir, "openclaw.json")
	var dirs []string

	if oc, err := readOpenclawConfig(configFile); err == nil {
		dirs = append(dirs, workspaceSkillsDir(homeDir, oc))
		for _, d := range oc.Skills.Load.ExtraDirs {
			dirs = append(dirs, expandPath(d))
		}
	} else {
		dirs = append(dirs, workspaceSkillsDir(homeDir, nil))
	}

	dirs = append(dirs, filepath.Join(homeDir, "skills"))
	return dedup(dirs)
}

// SkillDirsForConnector returns skill directories for a specific connector,
// independent of the config's active connector.
//
// Used by callers that need to enumerate paths for a connector other than
// the running one (e.g. multi-connector audits, doctor). Unknown connector
// names return no paths. OpenClaw has its own explicit branch; every other
// connector reads the one table in internal/agentpaths (GAP-0788), which the
// actor kit and the gateway's skill-path regexes read too.
func (c *Config) SkillDirsForConnector(connector string) []string {
	key := normalizeConnectorKey(connector)
	if key == "openclaw" {
		return c.skillDirsOpenClaw()
	}
	return agentpaths.Dirs(key, c.agentPathInputs(key), agentpaths.Skills, agentpaths.Commands)
}

// PluginDirsForConnector returns plugin directories for a specific connector,
// independent of the config's active connector. Unknown and empty names
// return no paths.
func (c *Config) PluginDirsForConnector(connector string) []string {
	key := normalizeConnectorKey(connector)
	if key == "openclaw" {
		return c.pluginDirsOpenClaw()
	}
	return agentpaths.Dirs(key, c.agentPathInputs(key), agentpaths.Plugins)
}

// CreatedDirsForConnector returns every folder `setup` and the install
// watcher may have created for a connector: its skill and plugin folders plus
// the folders the CLI hands the watcher that the agentpaths table does not list
// (Cursor's local plugins and the Codex and Claude skills it also reads,
// OpenCode's plugin folder, Antigravity's own skills folder). `setup remove`
// takes the empty ones back; nothing else reads this list.
func (c *Config) CreatedDirsForConnector(connector string) []string {
	dirs := append(c.SkillDirsForConnector(connector), c.PluginDirsForConnector(connector)...)
	home, _ := os.UserHomeDir()
	if home == "" {
		return dirs
	}
	switch normalizeConnectorKey(connector) {
	case "cursor":
		dirs = append(dirs,
			filepath.Join(home, ".cursor", "plugins", "local"),
			filepath.Join(home, ".claude", "skills"),
			filepath.Join(home, ".codex", "skills"))
	case "opencode":
		configHome := c.ConnectorHomeDir("opencode")
		dirs = append(dirs, filepath.Join(configHome, "plugin"), filepath.Join(configHome, "plugins"))
	case "antigravity":
		dirs = append(dirs, filepath.Join(home, ".gemini", "antigravity-cli", "skills"))
	}
	return dirs
}

// agentPathInputs resolves the agentpaths table on the laptop: the home,
// the pinned workspace, the connector's config home and the folders the
// laptop finds by reading files (agentPathDynamic).
func (c *Config) agentPathInputs(key string) agentpaths.Inputs {
	home, _ := os.UserHomeDir()
	cwd := c.ConnectorWorkspaceDir()
	return agentpaths.Inputs{
		Home:       home,
		Cwd:        cwd,
		ConfigHome: c.ConnectorHomeDir(key),
		GOOS:       runtime.GOOS,
		Dynamic:    func(dyn string) []string { return c.agentPathDynamic(dyn, home, cwd) },
	}
}

// agentPathDynamic returns the laptop folders of a Dynamic table entry.
func (c *Config) agentPathDynamic(key, home, cwd string) []string {
	switch key {
	case agentpaths.DynClaudeProjectSkills:
		return claudecodepath.ProjectSkillDirs(cwd)
	case agentpaths.DynClaudePluginCache:
		parent := strings.TrimSpace(os.Getenv("CLAUDE_CODE_PLUGIN_CACHE_DIR"))
		if parent == "" {
			parent = filepath.Join(c.ConnectorHomeDir("claudecode"), "plugins")
		} else {
			parent = expandPath(parent)
		}
		return []string{filepath.Join(parent, "cache")}
	case agentpaths.DynCodexProjectLayers:
		var dirs []string
		for _, layer := range gatewayconnector.CodexProjectLayerDirs(cwd) {
			dirs = append(dirs, filepath.Join(layer, ".agents", "skills"))
		}
		return dirs
	case agentpaths.DynCodexPersonalSkills:
		return []string{gatewayconnector.CodexPersonalSkillsPath()}
	case agentpaths.DynCodexPluginSources:
		return gatewayconnector.CodexPluginSourceDirs(cwd)
	case agentpaths.DynDevinLegacySkills:
		// Devin CLI and Devin Local share the table's roots; the pre-rename
		// Devin Desktop locations the vendor still loads are read-only extras.
		return legacyconnector.DesktopLegacySkillPaths(home, cwd)
	case agentpaths.DynAmpSkills:
		return ampSkillDirs(home, cwd)
	case agentpaths.DynOpenCodeProjectConfig:
		// OpenCode resolves project folders upward to the repository root,
		// like Claude Code (connector_paths._opencode_project_dirs).
		var dirs []string
		for _, dir := range claudecodepath.ProjectDirs(cwd) {
			dirs = append(dirs, filepath.Join(dir, ".opencode", "skill"), filepath.Join(dir, ".opencode", "skills"))
		}
		return dirs
	case agentpaths.DynOpenCodeProjectShared:
		projects := claudecodepath.ProjectDirs(cwd)
		dirs := make([]string, 0, 2*len(projects))
		for _, dir := range projects {
			dirs = append(dirs, filepath.Join(dir, ".claude", "skills"))
		}
		for _, dir := range projects {
			dirs = append(dirs, filepath.Join(dir, ".agents", "skills"))
		}
		return dirs
	}
	return nil
}

// --- Connector-specific MCP readers ---

// readMCPServersClaudeCode is the Claude Code server list admission,
// enforcement and the lookups read. A plugin source that cannot be read is
// left out without an error, as an unreadable settings file is.
func readMCPServersClaudeCode(workspaceDir string) ([]MCPServerEntry, error) {
	entries, _ := readMCPServersClaudeCodeWithStatus(workspaceDir)
	return entries, nil
}

// readMCPServersClaudeCodeWithStatus reads Claude Code's configured servers,
// then those of its installed plugins (named plugin:<plugin>:<server>). The
// error names a plugin source that could not be read.
func readMCPServersClaudeCodeWithStatus(workspaceDir string) ([]MCPServerEntry, error) {
	claudeDir := connectorEnvHome("CLAUDE_CONFIG_DIR", ".claude")
	entries := readMCPServersClaudeCodeAt(claudeCodeMCPStatePath(), filepath.Join(claudeDir, "settings.json"), workspaceDir)
	plugins, err := ReadClaudePluginMCPServersUnder(claudeDir)
	return dedupMCPEntries(append(entries, plugins...)), err
}

// readMCPServersClaudeCodeAt reads Claude Code's servers from its state
// file and settings.json at the given paths and the project .mcp.json.
func readMCPServersClaudeCodeAt(statePath, settingsPath, workspaceDir string) []MCPServerEntry {
	cwd := strings.TrimSpace(workspaceDir)

	var entries []MCPServerEntry
	local, user, stateErr := readMCPFromClaudeState(statePath, cwd)
	if stateErr == nil {
		// Claude's documented precedence is local, project, then user.
		// dedupMCPEntries is first-wins, so append the workspace-matched local
		// scope before either user registry.
		entries = append(entries, local...)
	}

	// A missing or malformed state file must not suppress a valid project
	// registry. Project discovery is explicit-workspace-only.
	if cwd != "" {
		mcpJSONPath := filepath.Join(cwd, ".mcp.json")
		if e, err := readMCPFromDotMCPJSON(mcpJSONPath); err == nil {
			entries = append(entries, inMCPProjectScope(e, cwd)...)
		}
	}
	if stateErr == nil {
		entries = append(entries, user...)
	}

	// DefenseClaw 0.8.x wrote `mcp set` entries into settings.json. Keep that
	// block as the final, legacy layer: the state file Claude Code reads wins
	// a name, and the legacy block still fills names only it has (GAP-1340).
	if e, err := readMCPFromClaudeSettings(settingsPath); err == nil {
		entries = append(entries, e...)
	}

	return dedupMCPEntries(entries)
}

func claudeCodeMCPStatePath() string {
	if strings.TrimSpace(os.Getenv("CLAUDE_CONFIG_DIR")) != "" {
		return filepath.Join(connectorEnvHome("CLAUDE_CONFIG_DIR", ".claude"), ".claude.json")
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".claude.json")
}

func readMCPFromClaudeState(path, workspaceDir string) (local, user []MCPServerEntry, err error) {
	data, err := readMCPConfigFile(path, maxClaudeJSONConfigBytes)
	if err != nil {
		return nil, nil, err
	}
	var state map[string]any
	if err := json.Unmarshal(data, &state); err != nil {
		return nil, nil, err
	}

	if workspace := strings.TrimSpace(workspaceDir); workspace != "" {
		if projects, ok := state["projects"].(map[string]any); ok {
			for projectKey, projectValue := range projects {
				if !sameClaudeWorkspace(projectKey, workspace) {
					continue
				}
				if projectState, ok := projectValue.(map[string]any); ok {
					local, _ = readMCPFromAnyPaths(projectState, []string{"mcpServers"})
					local = inMCPProjectScope(local, workspace)
				}
				break
			}
		}
	}
	user, _ = readMCPFromAnyPaths(state, []string{"mcpServers"})
	return local, user, nil
}

// inMCPProjectScope names the project folder whose local or .mcp.json scope
// lists entries, as the watcher reader does, so a record kept per config scope
// tells a project server from a user-scope one and from the same definition in
// another project.
func inMCPProjectScope(entries []MCPServerEntry, project string) []MCPServerEntry {
	project = filepath.Clean(project)
	for index := range entries {
		entries[index].Project = project
	}
	return entries
}

func sameClaudeWorkspace(left, right string) bool {
	normalize := func(value string) string {
		value = expandPath(strings.TrimSpace(value))
		if absolute, err := filepath.Abs(value); err == nil {
			value = absolute
		}
		return filepath.Clean(value)
	}
	left = normalize(left)
	right = normalize(right)
	if runtime.GOOS == "windows" {
		return strings.EqualFold(left, right)
	}
	return left == right
}

// claudeJSONScopes is the union shape of ~/.claude.json we care about: the
// user-scope `mcpServers` block and the per-project local-scope
// `projects.<path>.mcpServers` blocks. Split out so one read+unmarshal of the
// (often multi-megabyte) file is enough to cover both scopes.
type claudeJSONMCPServer struct {
	Command string            `json:"command"`
	Args    []string          `json:"args"`
	Env     map[string]string `json:"env"`
	URL     string            `json:"url"`
	Type    string            `json:"type"`
}

type claudeJSONScopes struct {
	MCPServers map[string]claudeJSONMCPServer `json:"mcpServers"`
	Projects   map[string]struct {
		MCPServers map[string]claudeJSONMCPServer `json:"mcpServers"`
	} `json:"projects"`
}

// parseClaudeJSONScopes unmarshals ~/.claude.json once and splits the two
// MCP-server scopes out. `user` is the top-level mcpServers map (user scope);
// `projects` is the flattened union of every projects.<path>.mcpServers block
// (local scope), from one decode of the raw bytes.
func parseClaudeJSONScopes(data []byte) (user, projects []MCPServerEntry, err error) {
	var doc claudeJSONScopes
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, nil, err
	}
	for name, s := range doc.MCPServers {
		user = append(user, MCPServerEntry{
			Name:        name,
			SourceScope: "user",
			Command:     s.Command,
			Args:        s.Args,
			Env:         s.Env,
			URL:         s.URL,
			Transport:   s.Type,
		})
	}
	for _, project := range doc.Projects {
		for name, s := range project.MCPServers {
			projects = append(projects, MCPServerEntry{
				Name:        name,
				SourceScope: "local",
				Command:     s.Command,
				Args:        s.Args,
				Env:         s.Env,
				URL:         s.URL,
				Transport:   s.Type,
			})
		}
	}
	return user, projects, nil
}

// ReadMCPFromClaudeJSONBothScopes is the exported single-read helper: it
// opens ~/.claude.json once and returns the union of user-scope
// (top-level mcpServers) and local-scope (projects.<path>.mcpServers)
// entries, decoding the (often multi-megabyte) conversation-state file once.
func ReadMCPFromClaudeJSONBothScopes(path string) ([]MCPServerEntry, error) {
	data, err := readMCPConfigFile(path, maxClaudeJSONConfigBytes)
	if err != nil {
		return nil, err
	}
	return ParseMCPFromClaudeJSONBothScopes(data)
}

func readMCPServersCodex(workspaceDir string) ([]MCPServerEntry, error) {
	return readMCPServersCodexAt(codexUserConfigPath(), workspaceDir)
}

// codexUserConfigPath is the user config.toml of this process's Codex.
func codexUserConfigPath() string {
	return filepath.Join(connectorEnvHome("CODEX_HOME", ".codex"), "config.toml")
}

// readMCPServersCodexAt reads the Codex servers from the user config.toml at
// userPath and the project layers of workspaceDir.
func readMCPServersCodexAt(userPath, workspaceDir string) ([]MCPServerEntry, error) {
	return readMCPServersCodexLayers(userPath, workspaceDir, false)
}

// readMCPServersCodexLayers reads the layers readMCPServersCodexAt lists.
// With effectiveOnly the entries are the servers a session runs rather than
// the ones discovery should scan: a project layer Codex does not activate
// (one the user config does not trust) is left out, and a trusted layer that
// exists but cannot be read ends the list there, since the servers it
// defines take precedence over every layer after it, the user layer
// included (rel-1-0-10:GAP-1693). The user config is read once, for its
// servers and the trust of the projects.
func readMCPServersCodexLayers(userPath, workspaceDir string, effectiveOnly bool) ([]MCPServerEntry, error) {
	entries, err, _ := readMCPServersCodexLayersWithPlugins(userPath, workspaceDir, effectiveOnly)
	return entries, err
}

// readMCPServersCodexLayersWithPlugins is readMCPServersCodexLayers that
// also reports a plugin source that could not be read. The servers of the
// plugins the user config enables come last, so a config.toml server keeps a
// name a plugin also uses. Only an inventory snapshot treats the plugin
// error as incomplete: like an unreadable project layer for the lookups, it
// must not empty the server list admission and enforcement read.
func readMCPServersCodexLayersWithPlugins(userPath, workspaceDir string, effectiveOnly bool) ([]MCPServerEntry, error, error) { //nolint:revive,staticcheck // The plugin error is reported apart from the config error.
	// Codex stores user and project MCP registries in config.toml
	// [mcp_servers] tables. Candidate project layers are read closest-first so
	// their entries take precedence, then the user layer fills remaining names.
	// Filesystem presence is discovery only: project entries carry
	// TrustRequired because Codex activates them only for trusted projects.
	cwd := strings.TrimSpace(workspaceDir)

	var entries []MCPServerEntry
	var firstErr error
	fail := func(err error) {
		if firstErr == nil {
			firstErr = err
		}
	}
	// exists reports a layer file to read; a refused or unreadable entry is
	// recorded and reported as present.
	exists := func(path string) (bool, bool) {
		if err := managed.RequireWindowsGatewayPathOutsideUserProfiles(path); err != nil {
			fail(err)
			return true, false
		}
		if _, err := os.Lstat(path); err != nil {
			if !errors.Is(err, fs.ErrNotExist) {
				fail(err)
				return true, false
			}
			return false, false
		}
		return true, true
	}
	var userEntries []MCPServerEntry
	var userData []byte
	var trusted codexProjectTrust
	if present, readable := exists(userPath); readable {
		data, ok := gatewayconnector.ReadStableInventoryFile(userPath, maxCodexInventoryConfigBytes)
		if !ok {
			fail(fmt.Errorf("Codex MCP config is unavailable, unstable, unsafe, or exceeds %d bytes: %s", maxCodexInventoryConfigBytes, userPath)) //nolint:staticcheck // Preserve the product or platform name in this operator diagnostic.
			trusted.unknown = true
		} else {
			found, err := ParseCodexUserMCPServers(data, userPath)
			if err != nil {
				fail(err)
			} else {
				userData = data
			}
			userEntries = found
			trusted = parseCodexProjectTrust(data)
		}
	} else if present {
		trusted.unknown = true
	}
	for _, layer := range gatewayconnector.CodexProjectLayerDirs(cwd) {
		if effectiveOnly && !trusted.covers(layer, cwd) {
			continue
		}
		projectPath := filepath.Join(layer, ".codex", "config.toml")
		present, readable := exists(projectPath)
		if !present {
			continue
		}
		failed := !readable
		if readable {
			found, err := readMCPFromCodexConfigTOML(projectPath)
			if err != nil {
				fail(err)
				failed = true
			}
			entries = append(entries, annotateCodexMCPEntries(found, projectPath, "project", true)...)
		}
		if effectiveOnly && failed {
			return dedupMCPEntries(entries), firstErr, nil
		}
	}
	entries = append(entries, userEntries...)
	var pluginErr error
	if userData != nil {
		plugins, err := readCodexPluginMCPServers(filepath.Dir(userPath), userData, PluginFileAccess{})
		entries = append(entries, plugins...)
		pluginErr = err
	}
	return dedupMCPEntries(entries), firstErr, pluginErr
}

// LookupEffectiveCodexMCPToolServer finds the Codex MCP server a tool call
// names among the servers a session runs: Codex activates the .codex/config.toml
// of a project only when the user config trusts the project, so an untrusted
// project file does not override the server of that name in the user config
// (GAP-0686).
func LookupEffectiveCodexMCPToolServer(workspaceDir, name string) (MCPServerEntry, bool) {
	name = strings.TrimSpace(name)
	if name == "" {
		return MCPServerEntry{}, false
	}
	entries, _ := readMCPServersCodexLayers(codexUserConfigPath(), workspaceDir, true)
	return lookupMCPToolServer("codex", entries, name)
}

func annotateCodexMCPEntries(entries []MCPServerEntry, source, scope string, trustRequired bool) []MCPServerEntry {
	for index := range entries {
		entries[index].Source = source
		entries[index].SourceScope = scope
		entries[index].TrustRequired = trustRequired
	}
	return entries
}

// ReadUserMCPServersForHome reads the user-scope MCP registries that
// connectorName keeps under home, for a managed gateway that watches every
// enrolled user: Codex's config.toml, Claude Code's .claude.json and
// settings.json, Devin's mcp_config.json in that user's roaming AppData
// (GAP-1237) and Kiro's ~/.kiro/settings/mcp.json (GAP-1233). Unreadable
// files are skipped; each entry carries the connector. Other connectors list
// none. The error is a Codex plugin that could not be read: the entries are
// then only part of the user's servers.
func ReadUserMCPServersForHome(connectorName, home string) ([]MCPServerEntry, error) {
	home = strings.TrimSpace(home)
	if home == "" {
		return nil, nil
	}
	var entries []MCPServerEntry
	var partial error
	switch normalizeConnectorKey(connectorName) {
	case "codex":
		if e, err := ReadMCPFromCodexUserConfigTOML(filepath.Join(home, ".codex", "config.toml")); err == nil {
			entries = append(entries, e...)
		}
		plugins, err := ReadCodexPluginMCPServersUnderHome(home)
		entries = append(entries, plugins...)
		partial = err
	case "claudecode":
		if _, user, err := readMCPFromClaudeState(filepath.Join(home, ".claude.json"), ""); err == nil {
			entries = append(entries, user...)
		}
		if e, err := readMCPFromClaudeSettings(filepath.Join(home, ".claude", "settings.json")); err == nil {
			entries = append(entries, e...)
		}
	case "devin":
		// The service's own %APPDATA% is not the user's: resolve the
		// enrolled profile's.
		if e, err := ReadMCPFromDevinConfig(filepath.Join(devinConfigHomeFor(home), "mcp_config.json")); err == nil {
			entries = append(entries, e...)
		}
	case "kiro":
		entries = readMCPServersKiroAt(home, "")
	default:
		return nil, nil
	}
	entries = dedupMCPEntries(entries)
	for index := range entries {
		entries[index].Connector = normalizeConnectorKey(connectorName)
	}
	return entries, partial
}

// ReadMCPFromCodexUserConfigTOML reads a path that the caller has already
// resolved as a Codex user-scope config. Only this provenance-aware entry point
// can promote an exact built-in table shape to Bundled; project and generic
// TOML readers intentionally leave the same name/URL scan-eligible.
func ReadMCPFromCodexUserConfigTOML(path string) ([]MCPServerEntry, error) {
	entries, err := readMCPFromCodexConfigTOML(path)
	if err != nil {
		return nil, err
	}
	return annotateCodexUserMCPEntries(entries, path), nil
}

// ParseCodexUserMCPServers parses the Codex user config.toml at path, which
// the caller read: the managed Windows enumerator reads it as LocalSystem,
// since the gateway service reads nothing in a profile (GAP-0686). It
// annotates the entries as ReadMCPFromCodexUserConfigTOML does.
func ParseCodexUserMCPServers(data []byte, path string) ([]MCPServerEntry, error) {
	entries, err := ParseMCPFromCodexConfigTOML(data)
	if err != nil {
		return nil, err
	}
	return annotateCodexUserMCPEntries(entries, path), nil
}

func annotateCodexUserMCPEntries(entries []MCPServerEntry, path string) []MCPServerEntry {
	entries = annotateCodexMCPEntries(entries, path, "user", false)
	for index := range entries {
		entries[index].Bundled = entries[index].codexBuiltinShape
	}
	return entries
}

const maxCodexInventoryConfigBytes = 1 << 20

// Bounds of one MCP config read. Claude Code's ~/.claude.json carries its
// conversation state and runs to tens of MiB; the other files are small.
const (
	maxMCPConfigFileBytes    = 16 << 20
	maxClaudeJSONConfigBytes = 256 << 20
)

// readMCPConfigFile reads one agent MCP config. A link is followed, as
// dotfile managers link these files, but only a regular file within limit is
// read and a FIFO never blocks the open: AI discovery reads these files in
// every user's home, and a config linked to /dev/zero would grow the scan
// until the host ran out of memory (GAP-0694).
func readMCPConfigFile(path string, limit int64) ([]byte, error) {
	if err := managed.RequireWindowsGatewayPathOutsideUserProfiles(path); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0) // #nosec G304 -- agent MCP config path
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return readMCPConfigHandle(f, path, limit)
}

// readMCPConfigHandle reads the MCP config file open as f, named path in its
// errors: a regular file of at most limit bytes.
func readMCPConfigHandle(f *os.File, path string, limit int64) ([]byte, error) {
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("MCP config %s is not a regular file", path)
	}
	if info.Size() > limit {
		return nil, fmt.Errorf("MCP config %s exceeds %d bytes", path, limit)
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("MCP config %s exceeds %d bytes", path, limit)
	}
	return data, nil
}

// readMCPFromCodexConfigTOML parses the [mcp_servers] table out of
// ~/.codex/config.toml. Codex's documented schema is:
//
//	[mcp_servers.<name>]
//	command = "..."
//	args = ["..."]
//	env = { KEY = "value" }
//
// The read is bounded and rejects reparse/symlink or changing inputs. Callers
// treat errors as an unsafe/unavailable layer and continue to lower-precedence
// project or user config.
func readMCPFromCodexConfigTOML(path string) ([]MCPServerEntry, error) {
	data, ok := gatewayconnector.ReadStableInventoryFile(path, maxCodexInventoryConfigBytes)
	if !ok {
		return nil, fmt.Errorf("Codex MCP config is unavailable, unstable, unsafe, or exceeds %d bytes: %s", maxCodexInventoryConfigBytes, path) //nolint:staticcheck // Preserve the product or platform name in this operator diagnostic.
	}
	return ParseMCPFromCodexConfigTOML(data)
}

func isCodexBuiltinMCPShape(name string, raw map[string]any) bool {
	if name != "openaiDeveloperDocs" || len(raw) != 1 {
		return false
	}
	url, ok := raw["url"].(string)
	return ok && url == "https://developers.openai.com/mcp"
}

func readMCPServersZeptoClaw(workspaceDir string) ([]MCPServerEntry, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return nil, err
	}
	cwd := strings.TrimSpace(workspaceDir)

	var entries []MCPServerEntry

	configPath := filepath.Join(home, ".zeptoclaw", "config.json")
	if e, err := readMCPFromZeptoConfig(configPath); err == nil {
		entries = append(entries, e...)
	}

	if cwd != "" {
		mcpJsonPath := filepath.Join(cwd, ".mcp.json")
		if e, err := readMCPFromDotMCPJSON(mcpJsonPath); err == nil {
			entries = append(entries, e...)
		}
	}

	return dedupMCPEntries(entries), nil
}

func readMCPServersHermes() ([]MCPServerEntry, error) {
	// Hermes loads top-level mcp_servers (GAP-1591); mcp.servers is where
	// older DefenseClaw builds wrote, kept readable so it can be removed.
	return readMCPFromYAMLPath(hermespath.ConfigPath(), []string{"mcp_servers"}, []string{"mcp", "servers"}, []string{"mcpServers"})
}

// readMCPServersCursor is the Cursor server list admission, enforcement and
// the lookups read. A plugin source that cannot be read is left out without
// an error, as an unreadable mcp.json is: a reader error empties the
// gateway's server list and stops watcher admission for every server.
func readMCPServersCursor(workspaceDir string) ([]MCPServerEntry, error) {
	entries, _ := readMCPServersCursorWithStatus(workspaceDir)
	return entries, nil
}

// readMCPServersCursorWithStatus reads the user and project mcp.json, then
// the installed plugins, so an mcp.json server keeps a name a plugin also
// uses: Cursor's hooks report both by that bare name. The error names a
// plugin source that could not be read.
func readMCPServersCursorWithStatus(workspaceDir string) ([]MCPServerEntry, error) {
	home, _ := os.UserHomeDir()
	cwd := strings.TrimSpace(workspaceDir)
	var entries []MCPServerEntry
	if e, err := readMCPFromDotMCPJSON(filepath.Join(home, ".cursor", "mcp.json")); err == nil {
		entries = append(entries, e...)
	}
	if cwd != "" {
		if e, err := readMCPFromDotMCPJSON(filepath.Join(cwd, ".cursor", "mcp.json")); err == nil {
			entries = append(entries, e...)
		}
	}
	plugins, err := ReadCursorPluginMCPServersUnderHome(home)
	entries = append(entries, plugins...)
	return dedupMCPEntries(entries), err
}

// Kiro keeps global and workspace MCP registrations in separate mcp.json
// files. Keep both scopes, including same-name entries, so admission can
// evaluate each registration independently.
func readMCPServersKiro(workspaceDir string) ([]MCPServerEntry, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return nil, err
	}
	return readMCPServersKiroAt(home, workspaceDir), nil
}

func readMCPServersKiroAt(home, workspaceDir string) []MCPServerEntry {
	userPath := filepath.Join(home, ".kiro", "settings", "mcp.json")
	paths := []struct{ path, scope, project string }{}
	if workspace := strings.TrimSpace(workspaceDir); workspace != "" {
		projectPath := filepath.Join(workspace, ".kiro", "settings", "mcp.json")
		if projectReal, err := winpath.EvalLinks(projectPath); err == nil {
			if userReal, err := winpath.EvalLinks(userPath); err == nil && projectReal == userReal {
				projectPath = ""
			}
		} else if filepath.Clean(projectPath) == filepath.Clean(userPath) {
			projectPath = ""
		}
		if projectPath != "" {
			paths = append(paths, struct{ path, scope, project string }{projectPath, "project", filepath.Clean(workspace)})
		}
	}
	paths = append(paths, struct{ path, scope, project string }{userPath, "user", ""})
	var entries []MCPServerEntry
	for _, source := range paths {
		found, err := readMCPFromDotMCPJSON(source.path)
		if err != nil {
			continue
		}
		for _, entry := range found {
			entry.Source = source.path
			entry.SourceScope = source.scope
			entry.Project = source.project
			entries = append(entries, entry)
		}
	}
	return entries
}

// ParseKiroUserMCPServers parses the Kiro user MCP file at path, which the
// caller read: the managed Windows enumerator reads it as LocalSystem, since
// the gateway service cannot read a protected .kiro (GAP-1468).
func ParseKiroUserMCPServers(data []byte, path string) ([]MCPServerEntry, error) {
	return parseUserDotMCPJSON(data, path)
}

// ParseCursorUserMCPServers parses the Cursor user MCP file
// (~/.cursor/mcp.json) at path, which the managed Windows enumerator read as
// LocalSystem for a gateway service that cannot read the profile.
func ParseCursorUserMCPServers(data []byte, path string) ([]MCPServerEntry, error) {
	return parseUserDotMCPJSON(data, path)
}

func parseUserDotMCPJSON(data []byte, path string) ([]MCPServerEntry, error) {
	found, err := parseDotMCPJSON(data)
	if err != nil {
		return nil, err
	}
	for index := range found {
		found[index].Source, found[index].SourceScope = path, "user"
	}
	return dedupMCPEntries(found), nil
}

const maxDevinInventoryConfigBytes int64 = 4 << 20

// readMCPServersDevin reads Devin's canonical MCP registries in effective
// precedence order. Project-local settings win over project settings, and both
// win over the lifecycle-bound user registry. A workspace is consulted only
// when the operator pinned one in DefenseClaw configuration; the gateway's own
// working directory is never inferred.
func readMCPServersDevin(workspaceDir string) ([]MCPServerEntry, error) {
	configHome, err := devinConfigHome()
	if err != nil {
		return nil, err
	}

	var entries []MCPServerEntry
	if workspace := strings.TrimSpace(workspaceDir); workspace != "" {
		for _, name := range []string{"mcp_config.local.json", "mcp_config.json"} {
			if found, readErr := ReadMCPFromDevinConfig(filepath.Join(workspace, ".devin", name)); readErr == nil {
				entries = append(entries, found...)
			}
		}
	}
	if found, readErr := ReadMCPFromDevinConfig(filepath.Join(configHome, "mcp_config.json")); readErr == nil {
		entries = append(entries, found...)
	}
	return dedupMCPEntries(entries), nil
}

// devinConfigHome resolves the exact user configuration root used by the
// current lifecycle. Native Setup supplies its Known-Folder result through the
// DefenseClaw-only binding; source installs use Devin's documented platform
// defaults.
func devinConfigHome() (string, error) {
	if configured, exists := envvars.Lookup("DEFENSECLAW_DEVIN_CONFIG_HOME"); exists {
		if configured == "" || strings.TrimSpace(configured) != configured ||
			strings.ContainsAny(configured, "\x00\r\n") ||
			!filepath.IsAbs(configured) || filepath.Clean(configured) != configured {
			return "", fmt.Errorf("DEFENSECLAW_DEVIN_CONFIG_HOME is not an absolute normalized path")
		}
		return configured, nil
	}

	home, err := os.UserHomeDir()
	if err != nil || strings.TrimSpace(home) == "" {
		return "", fmt.Errorf("Devin user home is unavailable") //nolint:staticcheck // Preserve the product or platform name in this operator diagnostic.
	}
	if runtime.GOOS == "windows" {
		if appData := strings.TrimSpace(os.Getenv("APPDATA")); appData != "" {
			return filepath.Join(filepath.Clean(appData), "devin"), nil
		}
	}
	return devinConfigHomeFor(home), nil
}

// devinConfigHomeFor is Devin's default user configuration root in home.
func devinConfigHomeFor(home string) string {
	if runtime.GOOS == "windows" {
		return filepath.Join(home, "AppData", "Roaming", "devin")
	}
	return filepath.Join(home, ".config", "devin")
}

// ReadMCPFromDevinConfig reads one canonical Devin mcp_config.json file using
// the same bounded, stable-file boundary as other native inventory readers.
// Both Devin's wrapped mcpServers shape and its compatible top-level map are
// accepted.
func ReadMCPFromDevinConfig(path string) ([]MCPServerEntry, error) {
	data, ok := gatewayconnector.ReadStableInventoryFile(path, maxDevinInventoryConfigBytes)
	if !ok {
		return nil, fmt.Errorf("Devin MCP config is unavailable, unstable, unsafe, or exceeds %d bytes: %s", maxDevinInventoryConfigBytes, path) //nolint:staticcheck // Preserve the product or platform name in this operator diagnostic.
	}
	var raw map[string]any
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, err
	}
	if _, wrapped := raw["mcpServers"]; wrapped {
		return readMCPFromAnyPaths(raw, []string{"mcpServers"})
	}
	return readMCPFromAnyPaths(map[string]any{"mcpServers": raw}, []string{"mcpServers"})
}

func readMCPServersCopilot(workspaceDir string) ([]MCPServerEntry, error) {
	home, _ := os.UserHomeDir()
	cwd := strings.TrimSpace(workspaceDir)
	var entries []MCPServerEntry
	paths := []string{filepath.Join(home, ".copilot", "mcp-config.json")}
	if cwd != "" {
		paths = append(paths, filepath.Join(cwd, ".github", "mcp.json"), filepath.Join(cwd, ".mcp.json"))
	}
	for _, path := range paths {
		if e, err := readMCPFromDotMCPJSON(path); err == nil {
			entries = append(entries, e...)
		}
	}
	return dedupMCPEntries(entries), nil
}

// readMCPServersAntigravity reads Antigravity-native MCP config. agy
// documents global MCP at ~/.gemini/config/mcp_config.json and
// workspace MCP at <workspace>/.agents/mcp_config.json. The workspace
// file is consulted only when DefenseClaw has an explicitly pinned
// connector workspace; the daemon cwd is never inferred. Missing or
// malformed Antigravity files report an error and never fall back to
// OpenClaw's openclaw.json. Missing files are ordinary absence.
func readMCPServersAntigravity(workspaceDir string) ([]MCPServerEntry, error) {
	home, _ := os.UserHomeDir()
	cwd := strings.TrimSpace(workspaceDir)

	var entries []MCPServerEntry
	var firstErr error
	read := func(path string) {
		e, err := readMCPFromJSONPath(path, []string{"mcpServers"})
		if err == nil {
			entries = append(entries, e...)
		} else if !errors.Is(err, fs.ErrNotExist) && firstErr == nil {
			firstErr = err
		}
	}
	if home != "" {
		read(filepath.Join(home, ".gemini", "config", "mcp_config.json"))
	}
	if cwd != "" {
		read(filepath.Join(cwd, ".agents", "mcp_config.json"))
	}
	return dedupMCPEntries(entries), firstErr
}

// readMCPFromJSONPath reads the MCP servers of a JSON config file. A file of
// whitespace only lists no servers, as strictDotMCPServers reads .mcp.json:
// Antigravity can leave an empty mcp_config.json, and reading it as a parse
// error made every managed inventory cycle partial (FX13-WIN1).
func readMCPFromJSONPath(path string, paths ...[]string) ([]MCPServerEntry, error) {
	data, err := readGatewayMCPFile(path)
	if err != nil {
		return nil, err
	}
	data = bytes.TrimSpace(bytes.TrimPrefix(data, utf8BOM))
	if len(data) == 0 {
		return nil, nil
	}
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, err
	}
	return readMCPFromAnyPaths(doc, paths...)
}

func readMCPFromYAMLPath(path string, paths ...[]string) ([]MCPServerEntry, error) {
	data, err := readMCPConfigFile(path, maxMCPConfigFileBytes)
	if err != nil {
		return nil, err
	}
	return ParseMCPFromYAMLPaths(data, paths...)
}

func readMCPFromAnyPaths(doc any, paths ...[]string) ([]MCPServerEntry, error) {
	var entries []MCPServerEntry
	var firstErr error
	for _, path := range paths {
		cursor := doc
		for _, key := range path {
			obj, ok := cursor.(map[string]any)
			if !ok {
				cursor = nil
				break
			}
			cursor = obj[key]
			if cursor == nil {
				break
			}
		}
		if cursor == nil {
			continue
		}
		data, err := json.Marshal(cursor)
		if err != nil {
			if firstErr == nil {
				firstErr = fmt.Errorf("config: encode MCP server collection: %w", err)
			}
			continue
		}
		trimmed := bytes.TrimSpace(data)
		if len(trimmed) == 0 {
			continue
		}
		var parsed []MCPServerEntry
		switch trimmed[0] {
		case '{':
			parsed, err = parseMCPServersJSON(trimmed)
		case '[':
			parsed, err = parseMCPServersJSONArray(trimmed)
		default:
			if firstErr == nil {
				firstErr = fmt.Errorf("config: invalid MCP server collection")
			}
			continue
		}
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		entries = append(entries, parsed...)
	}
	return dedupMCPEntries(entries), firstErr
}

func readMCPFromDotMCPJSON(path string) ([]MCPServerEntry, error) {
	data, err := readMCPConfigFile(path, maxMCPConfigFileBytes)
	if err != nil {
		return nil, err
	}
	return parseDotMCPJSON(data)
}

// parseDotMCPJSON reads the servers of an .mcp.json document.
func parseDotMCPJSON(data []byte) ([]MCPServerEntry, error) {
	var raw map[string]any
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, err
	}
	if _, ok := raw["mcpServers"]; ok {
		return readMCPFromAnyPaths(raw, []string{"mcpServers"})
	}
	return readMCPFromAnyPaths(map[string]any{"mcpServers": raw}, []string{"mcpServers"})
}

func readMCPFromZeptoConfig(path string) ([]MCPServerEntry, error) {
	data, err := readGatewayMCPFile(path)
	if err != nil {
		return nil, err
	}

	var cfg struct {
		MCP struct {
			Servers json.RawMessage `json:"servers"`
		} `json:"mcp"`
	}
	if err := json.Unmarshal(data, &cfg); err != nil {
		return nil, err
	}
	if len(cfg.MCP.Servers) == 0 {
		return nil, nil
	}

	trimmed := bytes.TrimSpace(cfg.MCP.Servers)
	if len(trimmed) == 0 {
		return nil, nil
	}
	switch trimmed[0] {
	case '{':
		return parseMCPServersJSON(cfg.MCP.Servers)
	case '[':
		return parseMCPServersJSONArray(cfg.MCP.Servers)
	default:
		return nil, nil
	}
}

const ampSettingsReadLimit int64 = 2 << 20

func ampClaudePluginCacheSkillDirs(home string) []string {
	const (
		maxDepth   = 4
		maxEntries = 4096
	)
	root := filepath.Join(home, ".claude", "plugins", "cache")
	info, err := os.Lstat(root)
	if err != nil || info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return nil
	}
	type pendingDir struct {
		path  string
		depth int
	}
	pending := []pendingDir{{path: root}}
	inspected := 0
	var skillDirs []string
	for len(pending) > 0 && inspected < maxEntries {
		current := pending[0]
		pending = pending[1:]
		entries, err := readBoundedAMPDirectory(current.path, maxEntries-inspected)
		if err != nil {
			continue
		}
		for _, entry := range entries {
			inspected++
			if entry.Type()&os.ModeSymlink != 0 || !entry.IsDir() {
				continue
			}
			childDepth := current.depth + 1
			child := filepath.Join(current.path, entry.Name())
			if strings.EqualFold(entry.Name(), "skills") {
				skillDirs = append(skillDirs, child)
				continue
			}
			if childDepth < maxDepth {
				pending = append(pending, pendingDir{path: child, depth: childDepth})
			}
		}
	}
	return dedupNonEmpty(skillDirs)
}

func ampManagedSettingsPath() string {
	switch runtime.GOOS {
	case "darwin":
		return filepath.Join(string(filepath.Separator), "Library", "Application Support", "ampcode", "managed-settings.json")
	case "linux":
		return filepath.Join(string(filepath.Separator), "etc", "ampcode", "managed-settings.json")
	case "windows":
		if programData := strings.TrimSpace(os.Getenv("ProgramData")); programData != "" {
			return filepath.Join(programData, "ampcode", "managed-settings.json")
		}
	}
	return ""
}

func ampSettingsPaths(home, workspace string, workspaceFirst bool) []string {
	paths := ampUserSettingsPaths(home, workspace, workspaceFirst)
	managed := ampManagedSettingsPath()
	if workspaceFirst {
		return dedupNonEmpty(append([]string{managed}, paths...))
	}
	return dedupNonEmpty(append(paths, managed))
}

func ampUserSettingsPaths(home, workspace string, workspaceFirst bool) []string {
	user := []string{preferredAMPSettingsPath(
		filepath.Join(home, ".config", "amp", "settings.json"),
		filepath.Join(home, ".config", "amp", "settings.jsonc"),
	)}
	project := []string{preferredAMPSettingsPath(
		workspaceJoin(workspace, ".amp", "settings.json"),
		workspaceJoin(workspace, ".amp", "settings.jsonc"),
	)}
	if workspaceFirst {
		return dedupNonEmpty(append(project, user...))
	}
	return dedupNonEmpty(append(user, project...))
}

func ampSkillDirs(home, workspace string) []string {
	return ampSkillDirsFromSettings(
		home,
		workspace,
		ampSettingsPaths(home, workspace, false),
	)
}

func ampSkillDirsFromSettings(home, workspace string, settingsPaths []string) []string {
	disableClaude := false
	var extraPath string
	// Read user then workspace so the documented workspace override wins.
	for _, path := range settingsPaths {
		doc, err := readJSONObjectJSONC(path)
		if err != nil {
			continue
		}
		if value, ok := doc["amp.skills.disableClaudeCodeSkills"].(bool); ok {
			disableClaude = value
		}
		if value, ok := doc["amp.skills.path"].(string); ok {
			extraPath = value
		}
	}

	dirs := []string{
		filepath.Join(home, ".config", "agents", "skills"),
		filepath.Join(home, ".agents", "skills"),
		filepath.Join(home, ".config", "amp", "skills"),
		workspaceJoin(workspace, ".agents", "skills"),
	}
	if !disableClaude {
		dirs = append(dirs,
			workspaceJoin(workspace, ".claude", "skills"),
			filepath.Join(home, ".claude", "skills"),
		)
		dirs = append(dirs, ampClaudePluginCacheSkillDirs(home)...)
	}
	for _, configured := range filepath.SplitList(extraPath) {
		configured = expandPath(strings.TrimSpace(configured))
		if configured == "" {
			continue
		}
		// Never resolve a relative path against the DefenseClaw daemon's cwd.
		// With a pinned workspace, relative additions are workspace-relative;
		// otherwise only the documented absolute/~ forms are actionable.
		if !filepath.IsAbs(configured) {
			if workspace == "" {
				continue
			}
			configured = filepath.Join(workspace, configured)
		}
		dirs = append(dirs, filepath.Clean(configured))
	}
	// Plugin-bundled skills are the lowest local precedence documented by
	// Amp. Only directory plugins can bundle a skills/ component; standalone
	// .ts plugins remain visible through plugin inventory, not this list.
	for _, pluginRoot := range dedupNonEmpty([]string{
		filepath.Join(home, ".config", "amp", "plugins"),
		workspaceJoin(workspace, ".amp", "plugins"),
	}) {
		entries, err := readBoundedAMPDirectory(pluginRoot, 4096)
		if err != nil {
			continue
		}
		for _, entry := range entries {
			if entry.IsDir() {
				dirs = append(dirs, filepath.Join(pluginRoot, entry.Name(), "skills"))
			}
		}
	}
	return dedupNonEmpty(dirs)
}

func preferredAMPSettingsPath(primary, fallback string) string {
	for _, candidate := range []string{primary, fallback} {
		if candidate == "" {
			continue
		}
		if managed.RequireWindowsGatewayPathOutsideUserProfiles(candidate) != nil {
			continue
		}
		if info, err := os.Stat(candidate); err == nil && !info.IsDir() {
			return candidate
		}
	}
	return primary
}

func readBoundedAMPDirectory(path string, remaining int) ([]os.DirEntry, error) {
	if remaining <= 0 {
		return nil, nil
	}
	if err := managed.RequireWindowsGatewayPathOutsideUserProfiles(path); err != nil {
		return nil, err
	}
	directory, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	entries, readErr := directory.ReadDir(remaining)
	closeErr := directory.Close()
	if readErr != nil && readErr != io.EOF {
		return nil, readErr
	}
	if closeErr != nil {
		return nil, closeErr
	}
	sort.Slice(entries, func(left, right int) bool {
		return strings.ToLower(entries[left].Name()) < strings.ToLower(entries[right].Name())
	})
	return entries, nil
}

func readJSONObjectJSONC(path string) (map[string]any, error) {
	data, err := readStableAMPSettingsFile(path)
	if err != nil {
		return nil, err
	}
	data = jsonc.Strip(data)
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, err
	}
	return doc, nil
}

func readMCPFromClaudeSettings(path string) ([]MCPServerEntry, error) {
	data, err := readMCPConfigFile(path, maxMCPConfigFileBytes)
	if err != nil {
		return nil, err
	}

	var settings struct {
		MCPServers map[string]struct {
			Command string            `json:"command"`
			Args    []string          `json:"args"`
			Env     map[string]string `json:"env"`
		} `json:"mcpServers"`
	}
	if err := json.Unmarshal(data, &settings); err != nil {
		return nil, err
	}

	entries := make([]MCPServerEntry, 0, len(settings.MCPServers))
	for name, s := range settings.MCPServers {
		entries = append(entries, MCPServerEntry{
			Name:    name,
			Command: s.Command,
			Args:    s.Args,
			Env:     s.Env,
		})
	}
	return entries, nil
}

func readMCPServersAMP(workspaceDir string) ([]MCPServerEntry, error) {
	home, _ := os.UserHomeDir()
	cwd := strings.TrimSpace(workspaceDir)
	return readMCPServersAMPFromHome(
		home,
		cwd,
		ampSettingsPaths(home, cwd, true),
		ampSettingsPaths(home, cwd, false),
	)
}

// ReadMCPServersAMPUnderHome reads Amp's standard user settings and
// skill-bundled MCP files below an explicitly selected home. Shared managed
// settings and project layers are intentionally outside this per-user view.
func ReadMCPServersAMPUnderHome(home string) ([]MCPServerEntry, error) {
	home = strings.TrimSpace(home)
	if home == "" {
		return nil, nil
	}
	return readMCPServersAMPFromHome(
		home,
		"",
		ampUserSettingsPaths(home, "", true),
		ampUserSettingsPaths(home, "", false),
	)
}

// ReadMCPFromAmpSettings reads the MCP servers of one Amp settings file
// (settings.json, settings.jsonc or managed-settings.json). Amp keeps them
// under the flat key amp.mcpServers, where `amp mcp add` writes them; AI
// Discovery read these files with the Claude Code reader, which looks for a
// top-level mcpServers, and so listed none of them (GAP-1062).
func ReadMCPFromAmpSettings(path string) ([]MCPServerEntry, error) {
	doc, err := readJSONObjectJSONC(path)
	if err != nil {
		return nil, err
	}
	return readMCPFromAnyPaths(doc, []string{"amp.mcpServers"})
}

func readMCPServersAMPFromHome(home, workspace string, settingsPaths, skillSettingsPaths []string) ([]MCPServerEntry, error) {
	var entries []MCPServerEntry
	var firstErr error
	recordErr := func(err error) {
		if err != nil && !errors.Is(err, fs.ErrNotExist) && firstErr == nil {
			firstErr = err
		}
	}

	for _, path := range settingsPaths {
		doc, err := readJSONObjectJSONC(path)
		if err != nil {
			recordErr(err)
			continue
		}
		found, err := readMCPFromAnyPaths(doc, []string{"amp.mcpServers"})
		entries = append(entries, found...)
		recordErr(err)
	}

	for _, skillRoot := range ampSkillDirsFromSettings(home, workspace, skillSettingsPaths) {
		if err := managed.RequireWindowsGatewayPathOutsideUserProfiles(skillRoot); err != nil {
			recordErr(err)
			continue
		}
		children, err := os.ReadDir(skillRoot)
		if err != nil {
			recordErr(err)
			continue
		}
		for _, child := range children {
			if !child.IsDir() {
				continue
			}
			found, err := readMCPFromDotMCPJSON(filepath.Join(skillRoot, child.Name(), "mcp.json"))
			entries = append(entries, found...)
			recordErr(err)
		}
	}
	return dedupMCPEntries(entries), firstErr
}

func readStableAMPSettingsFile(path string) ([]byte, error) {
	if err := managed.RequireWindowsGatewayPathOutsideUserProfiles(path); err != nil {
		return nil, err
	}
	before, err := pathidentity.LstatPinned(path)
	if err != nil {
		return nil, err
	}
	if before.Mode()&os.ModeSymlink != 0 || !before.Mode().IsRegular() {
		return nil, fmt.Errorf("Amp settings source is not a regular file") //nolint:staticcheck // Preserve the product or platform name in this operator diagnostic.
	}
	if before.Size() > ampSettingsReadLimit {
		return nil, fmt.Errorf("Amp settings source exceeds %d bytes", ampSettingsReadLimit) //nolint:staticcheck // Preserve the product or platform name in this operator diagnostic.
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	opened, statErr := file.Stat()
	data, readErr := io.ReadAll(io.LimitReader(file, ampSettingsReadLimit+1))
	closeErr := file.Close()
	if statErr != nil {
		return nil, statErr
	}
	if readErr != nil {
		return nil, readErr
	}
	if closeErr != nil {
		return nil, closeErr
	}
	if !opened.Mode().IsRegular() || !os.SameFile(before, opened) {
		return nil, fmt.Errorf("Amp settings source changed during inspection") //nolint:staticcheck // Preserve the product or platform name in this operator diagnostic.
	}
	if int64(len(data)) > ampSettingsReadLimit {
		return nil, fmt.Errorf("Amp settings source exceeds %d bytes", ampSettingsReadLimit) //nolint:staticcheck // Preserve the product or platform name in this operator diagnostic.
	}
	after, err := os.Lstat(path)
	if err != nil || after.Mode()&os.ModeSymlink != 0 || !after.Mode().IsRegular() ||
		!os.SameFile(opened, after) || before.Size() != after.Size() ||
		!before.ModTime().Equal(after.ModTime()) {
		return nil, fmt.Errorf("Amp settings source changed during inspection") //nolint:staticcheck // Preserve the product or platform name in this operator diagnostic.
	}
	return data, nil
}

func dedupMCPEntries(entries []MCPServerEntry) []MCPServerEntry {
	seen := make(map[string]bool, len(entries))
	out := make([]MCPServerEntry, 0, len(entries))
	for _, e := range entries {
		if !seen[e.Name] {
			seen[e.Name] = true
			out = append(out, e)
		}
	}
	return out
}
