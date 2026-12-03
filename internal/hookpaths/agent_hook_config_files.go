// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package hookpaths

import (
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

// The hook config files of the agents DefenseClaw hooks into: the one list
// the gateway's agent hook config guard and the effect lane's
// agent_hook_config set are both built from, so a file one of them protects
// is never a file the other does not know.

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

// NamedProjectHookConfigFiles are the project hook files (AgentHookConfigProjectFiles)
// a shell statement run in cwd names as a plain argument of a move, install,
// sync or in-place edit (mv, install, rsync, sed), in any folder, cleaned: a
// write the shared registration reader then judges in a folder other than
// the working folder and its parents, the only ones a caller's registration
// set lists, takes the verdict cp and the same write from inside that folder
// get. A word with an = is read after its first one (--target-directory=D
// names no file, --suffix=X none either).
func NamedProjectHookConfigFiles(command, cwd, home string) []string {
	if !filepath.IsAbs(cwd) || !namesProjectHookConfigFile(command) {
		return nil
	}
	file, ok := parseShell(command)
	if !ok {
		return nil
	}
	fold := runtime.GOOS == "darwin" || runtime.GOOS == "windows"
	var out []string
	add := func(name string) {
		if name == "" || strings.ContainsAny(name, "\x00 \t\r\n") {
			return
		}
		placed := filepath.Clean(OperandPath(name, cwd))
		if !filepath.IsAbs(placed) {
			return
		}
		slashed := filepath.ToSlash(placed)
		for _, project := range AgentHookConfigProjectFiles {
			if len(slashed) <= len(project.Suffix) {
				continue
			}
			tail := slashed[len(slashed)-len(project.Suffix):]
			if (tail == project.Suffix || fold && strings.EqualFold(tail, project.Suffix)) && !slices.Contains(out, placed) {
				out = append(out, placed)
				return
			}
		}
	}
	syntax.Walk(file, func(node syntax.Node) bool {
		call, ok := node.(*syntax.CallExpr)
		if !ok || len(call.Args) < 2 {
			return true
		}
		program, fixed := StaticWord(call.Args[0], home)
		switch programBase(program) {
		case "mv", "gmv", "install", "ginstall", "rsync", "sed", "gsed":
		default:
			return true
		}
		if !fixed {
			return true
		}
		for _, arg := range call.Args[1:] {
			if value, fixed := StaticWord(arg, home); fixed {
				if _, after, assigned := strings.Cut(value, "="); assigned {
					value = after
				}
				add(value)
			}
		}
		return true
	})
	return out
}

// SortOutputOperands are the files the sort calls of a shell statement run
// in cwd write (sortOutputFiles: -o, --output), placed as write operands:
// the hook config guard reads them as it reads the other writers' operands.
func SortOutputOperands(command, cwd, home string) []string {
	if !filepath.IsAbs(cwd) || !strings.Contains(command, "sort") {
		return nil
	}
	file, ok := parseShell(command)
	if !ok {
		return nil
	}
	var out []string
	syntax.Walk(file, func(node syntax.Node) bool {
		call, ok := node.(*syntax.CallExpr)
		if !ok || len(call.Args) < 2 {
			return true
		}
		words := make([]string, 0, len(call.Args))
		for _, arg := range call.Args {
			value, fixed := StaticWord(arg, home)
			if !fixed {
				return true
			}
			words = append(words, value)
		}
		if program := programBase(words[0]); program != "sort" && program != "gsort" {
			return true
		}
		files, _ := sortOutputFiles(words)
		for _, name := range files {
			if name == "" || strings.ContainsRune(name, 0) {
				continue
			}
			if path := OperandPath(name, cwd); rootedOperand(path) && !slices.Contains(out, path) {
				out = append(out, path)
			}
		}
		return true
	})
	return out
}

// namesProjectHookConfigFile is the cheap gate of NamedProjectHookConfigFiles:
// the command holds the last name of a project hook file.
func namesProjectHookConfigFile(command string) bool {
	lower := strings.ToLower(command)
	for _, project := range AgentHookConfigProjectFiles {
		if strings.Contains(lower, path.Base(project.Suffix)) {
			return true
		}
	}
	return false
}
