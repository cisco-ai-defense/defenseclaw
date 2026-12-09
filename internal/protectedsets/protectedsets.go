// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// SPDX-License-Identifier: Apache-2.0

// Package protectedsets holds the shared lists of protected SSH and agent hook
// configuration files used by both internal/hookpaths and internal/effectrules.
// Keeping these definitions in a small leaf package lets internal/effectrules
// share the exact same protected file lists without importing internal/hookpaths
// or internal/actionfacts.
package protectedsets

import "path/filepath"

// AuthorizedKeysFiles names the user's authorized-keys files under ~/.ssh:
// the sshd default AuthorizedKeysFile (.ssh/authorized_keys and
// .ssh/authorized_keys2), the same set the direct-write rule
// persistence.ssh_authorized_keys_command protects. A symlink, a hard link
// and a direct write are judged against this one list.
var AuthorizedKeysFiles = [...]string{"authorized_keys", "authorized_keys2"}

// SSHControlFiles are the other files under ~/.ssh that sshd or ssh run or
// read as policy for the user: protected like the authorized-keys files.
var SSHControlFiles = [...]string{"config", "environment", "rc"}

// AuthorizedKeysPaths returns the AuthorizedKeysFiles paths under home using
// host path separators.
func AuthorizedKeysPaths(home string) []string {
	paths := make([]string, 0, len(AuthorizedKeysFiles))
	for _, name := range AuthorizedKeysFiles {
		paths = append(paths, filepath.Join(home, ".ssh", name))
	}
	return paths
}

// Formats of the agent hook config files: how the gateway reads a document
// to tell whether it still runs DefenseClaw's hooks.
const (
	// AgentHookConfigClaudeSettings is a Claude Code settings.json: hooks,
	// disableAllHooks and allowManagedHooksOnly.
	AgentHookConfigClaudeSettings = "claude-settings"
	// AgentHookConfigCopilotSettings is a Copilot CLI settings file, where
	// disableAllHooks switches every hook off.
	AgentHookConfigCopilotSettings = "copilot-settings"
	// AgentHookConfigJSONHooks is a JSON or JSONC file whose "hooks" member
	// holds DefenseClaw's hooks (Codex hooks.json, Cursor, Devin, Copilot).
	AgentHookConfigJSONHooks = "json-hooks"
	// AgentHookConfigCodexTOML is Codex's config.toml: [hooks] and the
	// [features] hooks switch.
	AgentHookConfigCodexTOML = "codex-toml"
	// AgentHookConfigOpenCodeConfig is an OpenCode config, whose "plugin"
	// list can name the bridge.
	AgentHookConfigOpenCodeConfig = "opencode-config"
	// AgentHookConfigBridge is a bridge plugin DefenseClaw installs
	// (OpenCode, Amp): the file is the whole install.
	AgentHookConfigBridge       = "bridge"
	AgentHookConfigHermesYAML   = "hermes-yaml"
	AgentHookConfigKiroSettings = "kiro-settings"
)

// AgentHookConfigProjectFile is a hook file an agent reads in any folder (a
// project or one of its parents); Suffix is its slash spelling below that
// folder, with a leading slash.
type AgentHookConfigProjectFile struct {
	Suffix, Format string
}

// AgentHookConfigProjectFiles are the hook files an agent reads in any
// folder that can switch DefenseClaw off or hold its hooks.
var AgentHookConfigProjectFiles = []AgentHookConfigProjectFile{
	{"/.claude/settings.json", AgentHookConfigClaudeSettings},
	{"/.claude/settings.local.json", AgentHookConfigClaudeSettings},
	{"/.github/copilot/settings.json", AgentHookConfigCopilotSettings},
	{"/.github/copilot/settings.local.json", AgentHookConfigCopilotSettings},
	{"/.github/hooks/defenseclaw.json", AgentHookConfigJSONHooks},
	{"/.codex/config.toml", AgentHookConfigCodexTOML},
	{"/.devin/hooks.v1.json", AgentHookConfigJSONHooks},
	{"/.kiro/hooks/defenseclaw.json", AgentHookConfigJSONHooks},
	{"/.kiro/agents/defenseclaw.json", AgentHookConfigJSONHooks},
	{"/.kiro/agents/kiro_default.json", AgentHookConfigJSONHooks},
}

// AgentHookConfigHomeFile is a per-user hook file; Parts are its path
// components below the account's home.
type AgentHookConfigHomeFile struct {
	Parts  []string
	Format string
	OS     string // empty for every OS; otherwise the only OS that uses this path
}

// ForOS reports whether this home config path applies to goos.
func (file AgentHookConfigHomeFile) ForOS(goos string) bool {
	return file.OS == "" || file.OS == goos
}

// AgentHookConfigHomeFiles are the per-user hook files under an account's
// home, at the paths the per-user setup writes them.
var AgentHookConfigHomeFiles = []AgentHookConfigHomeFile{
	{Parts: []string{".claude", "settings.json"}, Format: AgentHookConfigClaudeSettings},
	{Parts: []string{".claude", "settings.local.json"}, Format: AgentHookConfigClaudeSettings},
	{Parts: []string{".codex", "config.toml"}, Format: AgentHookConfigCodexTOML},
	{Parts: []string{".codex", "hooks.json"}, Format: AgentHookConfigJSONHooks},
	{Parts: []string{".config", "opencode", "plugins", "defenseclaw.js"}, Format: AgentHookConfigBridge},
	{Parts: []string{".config", "opencode", "config.json"}, Format: AgentHookConfigOpenCodeConfig},
	{Parts: []string{".config", "opencode", "opencode.json"}, Format: AgentHookConfigOpenCodeConfig},
	{Parts: []string{".config", "opencode", "opencode.jsonc"}, Format: AgentHookConfigOpenCodeConfig},
	{Parts: []string{".opencode", "opencode.json"}, Format: AgentHookConfigOpenCodeConfig},
	{Parts: []string{".opencode", "opencode.jsonc"}, Format: AgentHookConfigOpenCodeConfig},
	{Parts: []string{".cursor", "hooks.json"}, Format: AgentHookConfigJSONHooks},
	{Parts: []string{".config", "devin", "config.json"}, Format: AgentHookConfigJSONHooks},
	{Parts: []string{"AppData", "Roaming", "devin", "config.json"}, Format: AgentHookConfigJSONHooks, OS: "windows"},
	{Parts: []string{".copilot", "hooks", "defenseclaw.json"}, Format: AgentHookConfigJSONHooks},
	{Parts: []string{".copilot", "settings.json"}, Format: AgentHookConfigCopilotSettings},
	{Parts: []string{".copilot", "config.json"}, Format: AgentHookConfigCopilotSettings},
	{Parts: []string{".config", "amp", "plugins", "defenseclaw.ts"}, Format: AgentHookConfigBridge},
	{Parts: []string{".gemini", "config", "hooks.json"}, Format: AgentHookConfigJSONHooks},
	{Parts: []string{".kiro", "hooks", "defenseclaw.json"}, Format: AgentHookConfigJSONHooks},
	{Parts: []string{".kiro", "agents", "defenseclaw.json"}, Format: AgentHookConfigJSONHooks},
	{Parts: []string{".kiro", "agents", "kiro_default.json"}, Format: AgentHookConfigJSONHooks},
	{Parts: []string{".kiro", "settings", "cli.json"}, Format: AgentHookConfigKiroSettings},
}
