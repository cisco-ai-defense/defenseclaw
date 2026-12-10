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

// Package connectorsurface holds the pure, lightweight connector surface
// constants and helpers used by defenseclaw-hook and internal/hookcli without
// pulling in connector setup/teardown registries or embedded hook templates.
package connectorsurface

import (
	"encoding/json"
	"io"
	"os"
	"strings"
	"sync"

	"github.com/defenseclaw/defenseclaw/internal/claudedesktop"
	"github.com/defenseclaw/defenseclaw/internal/copilotargs"
	"github.com/defenseclaw/defenseclaw/internal/hookguard"
)

// Host surfaces.
const (
	HostSurfaceCLI       = "cli"
	HostSurfaceDesktop   = "desktop"
	HostSurfaceExtension = "extension"
)

// CopilotHookSurfaceVSCodeLocal is the --hook-surface value of a hook command
// that belongs to VS Code's user-level Copilot hook configuration.
const CopilotHookSurfaceVSCodeLocal = copilotargs.SurfaceVSCodeLocal

// HookSidecarMaxBytes bounds a hooks/.hookcfg document. Setup writes a few
// hundred bytes; anything larger is treated as corrupt or hostile.
const HookSidecarMaxBytes = 64 << 10

// ClaudeCodeLauncherGuardSubcommand is the first argument of the PreToolUse
// launcher guard on Windows.
const ClaudeCodeLauncherGuardSubcommand = hookguard.Subcommand

// SecureClientDeploymentVerified reports whether this host is an
// authenticated Secure Client deployment. internal/hookcli registers the real
// host classifier during init; internal/gateway/connector delegates to this
// seam so both binaries share one state without a circular import.
var SecureClientDeploymentVerified = func() bool { return false }

// agentSurfaceMarkers are lower-case, slash-separated path fragments of an
// agent engine's executable, per connector and surface.
var agentSurfaceMarkers = map[string]map[string][]string{
	"claudecode": {
		HostSurfaceExtension: {"/anthropic.claude-code-", "/jetbrains/"},
		HostSurfaceDesktop:   {"/claude.app/", "/windowsapps/claude_", "/packages/claude_"},
	},
	"codex": {
		HostSurfaceExtension: {"/openai.chatgpt-", "/jetbrains/"},
		HostSurfaceDesktop:   {"/codex.app/", "/windowsapps/openai.codex_", "/opt/chatgpt/", "/chatgpt.app/"},
	},
	"antigravity": {
		HostSurfaceDesktop: {"/antigravity.app/", "/usr/share/antigravity/", "/opt/antigravity/", "/programs/antigravity/"},
	},
	"cursor": {
		HostSurfaceDesktop: {"/cursor.app/", "/usr/share/cursor/", "/opt/cursor/", "/programs/cursor/"},
	},
}

// agentSurfaceDesktopPaths recognize a desktop app's engine by a path rule
// that a fixed fragment cannot express, per connector.
var agentSurfaceDesktopPaths = map[string]func(string) bool{
	"claudecode": claudedesktop.EngineBuildPath,
}

// agentSurfaceCLINames are engine executables that are always the CLI
// surface, even where a desktop app's bundle carries them.
var agentSurfaceCLINames = map[string]map[string]bool{
	"antigravity": {"agy": true, "agy.exe": true},
	"cursor":      {"cursor-agent": true, "cursor-agent.exe": true},
}

// agentSurfaceVariables maps a vendor surface variable's value (lower
// case) to a surface, per connector.
var agentSurfaceVariables = map[string]struct {
	name   string
	values map[string]string
}{
	"claudecode": {"CLAUDE_CODE_ENTRYPOINT", map[string]string{
		"cli": HostSurfaceCLI, "claude-vscode": HostSurfaceExtension, "claude-desktop": HostSurfaceDesktop,
	}},
	"codex": {"CODEX_INTERNAL_ORIGINATOR_OVERRIDE", map[string]string{
		"codex_cli_rs": HostSurfaceCLI, "codex_vscode": HostSurfaceExtension, "codex desktop": HostSurfaceDesktop,
		"codex_desktop": HostSurfaceDesktop,
	}},
}

var claudeDesktopEngineCaseSHOnce = sync.OnceValue(func() string {
	var alternatives []string
	for _, marker := range agentSurfaceMarkers["claudecode"][HostSurfaceDesktop] {
		alternatives = append(alternatives, "*"+marker+"*")
	}
	for _, name := range claudedesktop.EngineFolderNames() {
		alternatives = append(alternatives, "*/"+name+"/"+claudedesktop.EngineFolder+"/*")
	}
	for _, alternative := range alternatives {
		if strings.Trim(alternative, "abcdefghijklmnopqrstuvwxyz0123456789._-/*") != "" {
			panic("connectorsurface: Claude Desktop engine pattern " + alternative + " is not shell-safe")
		}
	}
	return strings.Join(alternatives, "|")
})

// ClaudeDesktopEngineCaseSH returns the POSIX shell case pattern matching
// Claude Desktop engine executable paths. Computed lazily on first use.
func ClaudeDesktopEngineCaseSH() string {
	return claudeDesktopEngineCaseSHOnce()
}

// NormalizeConnectorName folds case, whitespace, and legacy aliases to the
// canonical connector name.
func NormalizeConnectorName(name string) string {
	name = strings.TrimSpace(strings.ToLower(name))
	switch name {
	case "claude", "claude-code", "claude_code":
		return "claudecode"
	default:
		return name
	}
}

// IsProxyConnector reports whether name is a proxy-mode built-in connector.
func IsProxyConnector(name string) bool {
	switch NormalizeConnectorName(name) {
	case "openclaw", "zeptoclaw":
		return true
	default:
		return false
	}
}

// ClassifyAgentSurface names the surface (HostSurfaceCLI, ...Desktop or
// ...Extension) of a hook call of connectorName whose agent engine runs
// executable with the environment getenv reads, or "" when neither names one.
func ClassifyAgentSurface(connectorName, executable string, getenv func(string) string) string {
	name := NormalizeConnectorName(connectorName)
	if path := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(executable), `\`, "/")); path != "" {
		if agentSurfaceCLINames[name][path[strings.LastIndex(path, "/")+1:]] {
			return HostSurfaceCLI
		}
		for _, surface := range []string{HostSurfaceExtension, HostSurfaceDesktop} {
			for _, marker := range agentSurfaceMarkers[name][surface] {
				if strings.Contains(path, marker) {
					return surface
				}
			}
		}
		if match := agentSurfaceDesktopPaths[name]; match != nil && match(path) {
			return HostSurfaceDesktop
		}
	}
	if variable, ok := agentSurfaceVariables[name]; ok && getenv != nil {
		if surface, ok := variable.values[strings.ToLower(strings.TrimSpace(getenv(variable.name)))]; ok {
			return surface
		}
	}
	return ""
}

// ValidHostSurface returns surface when it names a host surface, else "".
func ValidHostSurface(surface string) string {
	switch surface = strings.ToLower(strings.TrimSpace(surface)); surface {
	case HostSurfaceCLI, HostSurfaceDesktop, HostSurfaceExtension:
		return surface
	}
	return ""
}

// StdinIsPiped reports a stdin that is a pipe or file, not a console.
func StdinIsPiped(stdin *os.File) bool {
	if stdin == nil {
		return false
	}
	info, err := stdin.Stat()
	return err == nil && info.Mode()&os.ModeCharDevice == 0
}

// IsCursorHookEvent reports whether r holds one JSON object with a top-level
// cursor_version string, the marker of every Cursor hook event. The object is
// read as a stream, value by value, so a large tool input is not held whole.
func IsCursorHookEvent(r io.Reader) bool {
	decoder := json.NewDecoder(r)
	if token, err := decoder.Token(); err != nil || token != json.Delim('{') {
		return false
	}
	found := false
	for decoder.More() {
		token, err := decoder.Token()
		if err != nil {
			return false
		}
		if key, _ := token.(string); key == "cursor_version" {
			var value string
			if decoder.Decode(&value) != nil {
				return false
			}
			found = found || value != ""
			continue
		}
		if !skipJSONValue(decoder) {
			return false
		}
	}
	if token, err := decoder.Token(); err != nil || token != json.Delim('}') {
		return false
	}
	return found
}

// skipJSONValue reads one JSON value token by token.
func skipJSONValue(decoder *json.Decoder) bool {
	depth := 0
	for {
		token, err := decoder.Token()
		if err != nil {
			return false
		}
		switch token {
		case json.Delim('{'), json.Delim('['):
			depth++
		case json.Delim('}'), json.Delim(']'):
			depth--
		}
		if depth == 0 {
			return true
		}
	}
}
