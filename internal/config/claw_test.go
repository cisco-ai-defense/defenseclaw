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
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/testenv"
)

// TestActiveConnector_Precedence pins the resolution order:
//
//	guardrail.connector  >  claw.mode  >  no connector
//
// Whitespace-only values must not "win" the fallback chain — they are
// treated as unset so a stray "  " in YAML can't silently mask a real
// claw.mode setting.
func TestActiveConnector_Precedence(t *testing.T) {
	tests := []struct {
		name      string
		connector string
		clawMode  ClawMode
		want      string
	}{
		{"explicit_connector_wins", "codex", "openclaw", "codex"},
		{"connector_overrides_mode", "claudecode", "openclaw", "claudecode"},
		{"empty_connector_uses_mode", "", "openclaw", "openclaw"},
		{"whitespace_connector_uses_mode", "  ", "zeptoclaw", "zeptoclaw"},
		{"both_empty_selects_none", "", "", ""},
		{"whitespace_mode_selects_none", "", "  ", ""},
		{"trims_connector", "  codex  ", "openclaw", "codex"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := &Config{}
			cfg.Guardrail.Connector = tt.connector
			cfg.Claw.Mode = tt.clawMode
			if got := cfg.activeConnector(); got != tt.want {
				t.Errorf("activeConnector() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestActiveConnector_NilSafe(t *testing.T) {
	var cfg *Config
	if got := cfg.activeConnector(); got != "" {
		t.Errorf("nil cfg activeConnector() = %q, want none", got)
	}
}

// TestOpenClawConfigCandidates pins the openclaw.json paths the gateway
// checks before it reports the claw.mode default as "OpenClaw is not
// installed" (#958): claw.config_file and <claw.home_dir>/openclaw.json,
// expanded and deduplicated, with the loader default when both are empty.
func TestOpenClawConfigCandidates(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	defaultPath := filepath.Join(home, ".openclaw", "openclaw.json")

	tests := []struct {
		name       string
		configFile string
		homeDir    string
		want       []string
	}{
		{"loader_defaults_dedupe", "~/.openclaw/openclaw.json", "~/.openclaw", []string{defaultPath}},
		{"both_empty_uses_default", "", "", []string{defaultPath}},
		{"custom_home_dir_adds_its_json", "~/.openclaw/openclaw.json", "/srv/oc", []string{defaultPath, filepath.Clean("/srv/oc/openclaw.json")}},
		{"home_dir_only", "", "/srv/oc", []string{filepath.Clean("/srv/oc/openclaw.json")}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := &Config{Claw: ClawConfig{ConfigFile: tt.configFile, HomeDir: tt.homeDir}}
			got := cfg.OpenClawConfigCandidates()
			if strings.Join(got, "|") != strings.Join(tt.want, "|") {
				t.Errorf("OpenClawConfigCandidates() = %q, want %q", got, tt.want)
			}
		})
	}

	var nilCfg *Config
	if got := nilCfg.OpenClawConfigCandidates(); len(got) != 1 || got[0] != defaultPath {
		t.Errorf("nil cfg OpenClawConfigCandidates() = %q, want [%q]", got, defaultPath)
	}
}

// TestSkillDirs_DispatchesViaConnector ensures the no-arg SkillDirs()
// honors guardrail.connector. This is the contract sidecar runWatcher
// and InstalledSkillCandidates rely on: callers that don't want to
// know about connectors get the right paths automatically.
func TestSkillDirs_DispatchesViaConnector(t *testing.T) {
	home, err := os.UserHomeDir()
	if err != nil {
		t.Skipf("UserHomeDir unavailable: %v", err)
	}

	tests := []struct {
		connector string
		mustHave  string
	}{
		{"codex", filepath.Join(home, ".agents", "skills")},
		{"claudecode", filepath.Join(home, ".claude", "skills")},
		{"zeptoclaw", filepath.Join(home, ".zeptoclaw", "skills")},
	}

	for _, tt := range tests {
		t.Run(tt.connector, func(t *testing.T) {
			cfg := &Config{}
			cfg.Guardrail.Connector = tt.connector
			cfg.Claw.HomeDir = "/tmp/should-be-ignored"

			dirs := cfg.SkillDirs()
			if !containsPath(dirs, tt.mustHave) {
				t.Errorf("SkillDirs() for %s did not return %q; got %v", tt.connector, tt.mustHave, dirs)
			}
			openclawDir := filepath.Join("/tmp/should-be-ignored", "skills")
			if containsPath(dirs, openclawDir) {
				t.Errorf("SkillDirs() for %s leaked OpenClaw path %q; got %v", tt.connector, openclawDir, dirs)
			}
		})
	}
}

// TestPluginDirs_DispatchesViaConnector mirrors SkillDirs dispatch
// for the plugin/extension surface.
func TestPluginDirs_DispatchesViaConnector(t *testing.T) {
	home, err := os.UserHomeDir()
	if err != nil {
		t.Skipf("UserHomeDir unavailable: %v", err)
	}

	tests := []struct {
		connector string
		want      string
	}{
		{"codex", filepath.Join(home, ".codex", "plugins", "cache")},
		{"claudecode", filepath.Join(home, ".claude", "plugins", "cache")},
		{"zeptoclaw", filepath.Join(home, ".zeptoclaw", "plugins")},
	}

	for _, tt := range tests {
		t.Run(tt.connector, func(t *testing.T) {
			cfg := &Config{}
			cfg.Guardrail.Connector = tt.connector
			cfg.Claw.HomeDir = "/tmp/should-be-ignored"

			dirs := cfg.PluginDirs()
			if !containsPath(dirs, tt.want) {
				t.Errorf("PluginDirs() for %s = %v, missing %q", tt.connector, dirs, tt.want)
			}
		})
	}
}

// TestSkillDirs_FallsBackToOpenClaw confirms the legacy default —
// when guardrail.connector is unset, SkillDirs() must keep returning
// OpenClaw paths (workspace/skills + claw_home/skills) so existing
// deployments don't drift.
func TestConnectorHomesHonorClientOverrides(t *testing.T) {
	root := t.TempDir()
	codexHome := filepath.Join(root, "codex-home")
	claudeHome := filepath.Join(root, "claude-home")
	t.Setenv("CODEX_HOME", codexHome)
	t.Setenv("CLAUDE_CONFIG_DIR", claudeHome)

	cfg := &Config{}
	if got := cfg.ConnectorHomeDir("codex"); got != codexHome {
		t.Fatalf("Codex home = %q, want %q", got, codexHome)
	}
	if got := cfg.ConnectorHomeDir("claudecode"); got != claudeHome {
		t.Fatalf("Claude config dir = %q, want %q", got, claudeHome)
	}
	if got := cfg.ConnectorHomeDir("claude-code"); got != claudeHome {
		t.Fatalf("Claude alias config dir = %q, want %q", got, claudeHome)
	}
	home, err := os.UserHomeDir()
	if err != nil {
		t.Skipf("UserHomeDir unavailable: %v", err)
	}
	codexSkillDir := filepath.Join(home, ".agents", "skills")
	if got := cfg.SkillDirsForConnector("codex"); !containsPath(got, codexSkillDir) {
		t.Fatalf("Codex skill dirs = %v, want personal path %q", got, codexSkillDir)
	}
	if got := cfg.PluginDirsForConnector("claudecode")[0]; got != filepath.Join(claudeHome, "plugins", "cache") {
		t.Fatalf("Claude plugin dir = %q", got)
	}
	cfg.Guardrail.Connector = "claude_code"
	if got := cfg.PluginDirs()[0]; got != filepath.Join(claudeHome, "plugins", "cache") {
		t.Fatalf("active Claude alias plugin dir = %q", got)
	}
	pluginParent := filepath.Join(root, "plugin-parent")
	t.Setenv("CLAUDE_CODE_PLUGIN_CACHE_DIR", pluginParent)
	if got := cfg.PluginDirsForConnector("claudecode")[0]; got != filepath.Join(pluginParent, "cache") {
		t.Fatalf("Claude plugin override dir = %q", got)
	}
}

func TestClaudePluginDirsIncludeAncestorAndNestedSkillsRoots(t *testing.T) {
	repository := filepath.Join(t.TempDir(), "repo")
	launch := filepath.Join(repository, "apps", "web")
	nested := filepath.Join(launch, "packages", "ui", ".claude", "skills")
	if err := os.MkdirAll(filepath.Join(repository, ".git"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(nested, 0o700); err != nil {
		t.Fatal(err)
	}

	cfg := &Config{}
	cfg.Claw.WorkspaceDir = launch
	dirs := cfg.PluginDirsForConnector("claudecode")
	for _, want := range []string{
		filepath.Join(repository, ".claude", "skills"),
		nested,
	} {
		if !containsPath(dirs, want) {
			t.Errorf("PluginDirsForConnector(claudecode) = %v, missing %q", dirs, want)
		}
	}
}

func TestSkillDirs_ExplicitOpenClaw(t *testing.T) {
	homeDir := t.TempDir()
	cfg := &Config{}
	cfg.Claw.Mode = "openclaw"
	cfg.Claw.HomeDir = homeDir
	cfg.Claw.ConfigFile = filepath.Join(homeDir, "openclaw.json")

	dirs := cfg.SkillDirs()
	wantSkillsDir := filepath.Join(homeDir, "skills")
	wantWorkspace := filepath.Join(homeDir, "workspace", "skills")

	if !containsPath(dirs, wantSkillsDir) {
		t.Errorf("SkillDirs() missing %q; got %v", wantSkillsDir, dirs)
	}
	if !containsPath(dirs, wantWorkspace) {
		t.Errorf("SkillDirs() missing %q; got %v", wantWorkspace, dirs)
	}
}

// An explicit OpenClaw selection keeps its plugin directories.
func TestPluginDirs_ExplicitOpenClaw(t *testing.T) {
	home := filepath.Join(t.TempDir(), "legacy-oc-home")
	cfg := &Config{}
	cfg.Claw.Mode = "openclaw"
	cfg.Claw.HomeDir = home

	dirs := cfg.PluginDirs()
	want := filepath.Join(home, "extensions")
	if len(dirs) != 1 || dirs[0] != want {
		t.Errorf("PluginDirs() = %v, want [%q]", dirs, want)
	}
}

// TestSkillDirsForConnector_DefaultArmDoesNotRecurse ensures the
// OpenClaw's explicit branch avoids recursion, while an unknown connector
// returns no agent paths.
func TestSkillDirsForConnector_DefaultArmDoesNotRecurse(t *testing.T) {
	homeDir := t.TempDir()
	cfg := &Config{}
	cfg.Guardrail.Connector = "future-connector"
	cfg.Claw.HomeDir = homeDir
	cfg.Claw.ConfigFile = filepath.Join(homeDir, "openclaw.json")

	dirs := cfg.SkillDirsForConnector("openclaw")
	if !containsPath(dirs, filepath.Join(homeDir, "skills")) {
		t.Errorf("SkillDirsForConnector(openclaw) did not include OpenClaw paths: %v", dirs)
	}

	dirs = cfg.SkillDirsForConnector("totally-unknown-connector")
	if len(dirs) != 0 {
		t.Errorf("SkillDirsForConnector(unknown) = %v, want none", dirs)
	}
}

// Kiro has no skills or plugin folder of its own. It must not fall back to
// OpenClaw's layout: the install watcher creates the folders it watches, and
// a Kiro-only install left an empty ~/.openclaw tree behind.
func TestKiroWatchDirsDoNotFallBackToOpenClaw(t *testing.T) {
	cfg := &Config{}
	cfg.Claw.HomeDir = filepath.Join(t.TempDir(), ".openclaw")
	if dirs := cfg.SkillDirsForConnector("kiro"); len(dirs) != 0 {
		t.Errorf("SkillDirsForConnector(kiro) = %v, want none", dirs)
	}
	if dirs := cfg.PluginDirsForConnector("kiro"); len(dirs) != 0 {
		t.Errorf("PluginDirsForConnector(kiro) = %v, want none", dirs)
	}
}

func TestReadMCPServersKiroKeepsUserAndWorkspaceScopes(t *testing.T) {
	home := t.TempDir()
	testenv.SetHome(t, home)
	workspace := filepath.Join(home, "project")
	userPath := filepath.Join(home, ".kiro", "settings", "mcp.json")
	projectPath := filepath.Join(workspace, ".kiro", "settings", "mcp.json")
	for path, body := range map[string]string{
		userPath:    `{"mcpServers":{"shared":{"command":"user-server"},"global":{"url":"https://example.test/mcp"}}}`,
		projectPath: `{"mcpServers":{"shared":{"command":"project-server"}}}`,
	} {
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	cfg := &Config{}
	cfg.Claw.WorkspaceDir = workspace
	entries, err := cfg.ReadMCPServersForConnector("kiro")
	if err != nil || len(entries) != 3 {
		t.Fatalf("Kiro entries = %+v, err = %v; want both scopes and same-name entries", entries, err)
	}
	var project, user, global bool
	for _, entry := range entries {
		switch {
		case entry.Name == "shared" && entry.SourceScope == "project":
			project = entry.Source == projectPath && entry.Project == workspace && entry.Command == "project-server"
		case entry.Name == "shared" && entry.SourceScope == "user":
			user = entry.Source == userPath && entry.Project == "" && entry.Command == "user-server"
		case entry.Name == "global" && entry.SourceScope == "user":
			global = entry.URL == "https://example.test/mcp"
		}
	}
	if !project || !user || !global {
		t.Fatalf("Kiro scope provenance = %+v", entries)
	}
	if managed, err := ReadUserMCPServersForHome("kiro", home); err != nil || len(managed) != 2 || managed[0].Connector != "kiro" {
		t.Fatalf("managed Kiro user entries = %+v, %v", managed, err)
	}
	cfg.Claw.WorkspaceDir = home
	if entries, err := cfg.ReadMCPServersForConnector("kiro"); err != nil || len(entries) != 2 {
		t.Fatalf("home workspace duplicate = %+v, err = %v", entries, err)
	}
}

func TestPluginDirsForConnector_DefaultArmDoesNotRecurse(t *testing.T) {
	home := filepath.Join(t.TempDir(), "foo")
	cfg := &Config{}
	cfg.Guardrail.Connector = "future-connector"
	cfg.Claw.HomeDir = home

	dirs := cfg.PluginDirsForConnector("openclaw")
	want := filepath.Join(home, "extensions")
	if len(dirs) != 1 || dirs[0] != want {
		t.Errorf("PluginDirsForConnector(openclaw) = %v, want [%s]", dirs, want)
	}
}

// TestReadMCPServers_DispatchesViaConnector hooks into the Codex
// branch. Codex reads the project .codex/config.toml [mcp_servers] table. We pin
// claw.workspace_dir to a temp dir with a known project config and confirm
// we get its entries back via the no-arg ReadMCPServers (i.e. the
// dispatcher honors the configured workspace, not the daemon cwd).
func TestReadMCPServers_DispatchesViaConnector(t *testing.T) {
	tmp := t.TempDir()
	projectConfigDir := filepath.Join(tmp, ".codex")
	if err := os.MkdirAll(projectConfigDir, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	mcpPath := filepath.Join(projectConfigDir, "config.toml")
	if err := os.WriteFile(mcpPath, []byte(`
[mcp_servers.hello]
command = "echo"
args = ["hi"]
`), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}

	// Isolate HOME so the real user's ~/.codex/config.toml (which may
	// register global MCP servers like playwright) doesn't leak into
	// the assertion below.
	testenv.SetHome(t, tmp)

	prev, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	t.Cleanup(func() { _ = os.Chdir(prev) })
	if err := os.Chdir(tmp); err != nil {
		t.Fatalf("chdir: %v", err)
	}

	cfg := &Config{}
	cfg.Guardrail.Connector = "codex"
	cfg.Claw.WorkspaceDir = tmp

	entries, err := cfg.ReadMCPServers()
	if err != nil {
		t.Fatalf("ReadMCPServers: %v", err)
	}
	if len(entries) != 1 || entries[0].Name != "hello" || entries[0].Command != "echo" {
		t.Errorf("entries = %+v, want [{hello echo …}]", entries)
	}
	if entries[0].Source != mcpPath || entries[0].SourceScope != "project" || !entries[0].TrustRequired {
		t.Errorf("project metadata = %+v, want source/project/trust-required", entries[0])
	}
}

func TestDevinInventoryUsesBoundUserAndPinnedWorkspace(t *testing.T) {
	root := t.TempDir()
	bound := filepath.Join(root, "bound-devin")
	ambient := filepath.Join(root, "ambient-profile")
	workspace := filepath.Join(root, "workspace")
	testenv.SetHome(t, ambient)
	t.Setenv("DEFENSECLAW_DEVIN_CONFIG_HOME", bound)

	writeMCP := func(path, body string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	writeMCP(filepath.Join(bound, "mcp_config.json"), `{"mcpServers":{"shared":{"command":"user"},"user":{"command":"user-only"}}}`)
	writeMCP(filepath.Join(ambient, ".config", "devin", "mcp_config.json"), `{"mcpServers":{"ambient":{"command":"must-not-leak"}}}`)
	writeMCP(filepath.Join(workspace, ".devin", "mcp_config.json"), `{"mcpServers":{"shared":{"command":"project"},"project":{"command":"project-only"}}}`)
	writeMCP(filepath.Join(workspace, ".devin", "mcp_config.local.json"), `{"mcpServers":{"shared":{"command":"local"},"local":{"command":"local-only"}}}`)
	openClawPath := filepath.Join(root, "openclaw.json")
	writeMCP(openClawPath, `{"mcp":{"servers":{"openclaw-leak":{"command":"must-not-leak"}}}}`)

	cfg := &Config{Claw: ClawConfig{WorkspaceDir: workspace, ConfigFile: openClawPath}}
	if got := cfg.ConnectorHomeDir("devin"); got != bound {
		t.Fatalf("ConnectorHomeDir(devin) = %q, want lifecycle-bound %q", got, bound)
	}
	entries, err := cfg.ReadMCPServersForConnector("devin")
	if err != nil {
		t.Fatal(err)
	}
	byName := mcpEntriesByName(entries)
	if len(entries) != 4 || byName["shared"].Command != "local" ||
		byName["project"].Command != "project-only" ||
		byName["user"].Command != "user-only" ||
		byName["local"].Command != "local-only" {
		t.Fatalf("Devin MCP entries = %+v, want local > project > bound user precedence", entries)
	}
	for _, forbidden := range []string{"ambient", "openclaw-leak"} {
		if hasMCPEntry(entries, forbidden) {
			t.Fatalf("Devin MCP entries leaked %q: %+v", forbidden, entries)
		}
	}

	t.Setenv("DEFENSECLAW_DEVIN_CONFIG_HOME", "relative")
	if got := cfg.ConnectorHomeDir("devin"); got != "" {
		t.Fatalf("invalid Devin binding resolved home %q", got)
	}
	if _, err := cfg.ReadMCPServersForConnector("devin"); err == nil {
		t.Fatal("invalid Devin binding did not fail MCP discovery")
	}
}

func TestReadMCPServers_UsesPinnedWorkspaceForProjectMCP(t *testing.T) {
	tmp := t.TempDir()
	home := filepath.Join(tmp, "home")
	workspace := filepath.Join(tmp, "repo")
	daemonCWD := filepath.Join(tmp, ".defenseclaw")
	for _, dir := range []string{
		home,
		filepath.Join(workspace, ".github"),
		filepath.Join(daemonCWD, ".github"),
	} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatalf("mkdir %s: %v", dir, err)
		}
	}
	testenv.SetHome(t, home)

	writeMCP := func(path, name string) {
		t.Helper()
		data, err := json.Marshal(map[string]any{
			"mcpServers": map[string]any{
				name: map[string]any{"command": "echo", "args": []string{name}},
			},
		})
		if err != nil {
			t.Fatalf("marshal %s: %v", name, err)
		}
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatalf("write %s: %v", path, err)
		}
	}
	writeMCP(filepath.Join(workspace, ".github", "mcp.json"), "pinned")
	writeMCP(filepath.Join(daemonCWD, ".github", "mcp.json"), "daemon-cwd")

	prev, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	t.Cleanup(func() { _ = os.Chdir(prev) })
	if err := os.Chdir(daemonCWD); err != nil {
		t.Fatalf("chdir: %v", err)
	}

	cfg := &Config{
		DataDir: daemonCWD,
		Claw:    ClawConfig{WorkspaceDir: workspace},
	}
	cfg.Guardrail.Connector = "copilot"

	entries, err := cfg.ReadMCPServers()
	if err != nil {
		t.Fatalf("ReadMCPServers: %v", err)
	}
	if !hasMCPEntry(entries, "pinned") {
		t.Fatalf("entries = %+v, want pinned workspace MCP server", entries)
	}
	if hasMCPEntry(entries, "daemon-cwd") {
		t.Fatalf("entries = %+v, should not read daemon cwd MCP server", entries)
	}
}

func TestClaudeStateMCPServersIncludesProjectsAfterFirst512(t *testing.T) {
	root := t.TempDir()
	projects := make(map[string]any)
	for i := 0; i < 512; i++ {
		projects[filepath.Join(root, fmt.Sprintf("a%03d", i))] = map[string]any{}
	}
	active := filepath.Join(root, "z-active")
	projects[active] = map[string]any{}
	data, err := json.Marshal(map[string]any{"projects": projects})
	if err != nil {
		t.Fatal(err)
	}
	entries, err := ClaudeStateMCPServers(data, func(project string) ([]byte, error) {
		if project == active {
			return []byte(`{"mcpServers":{"active":{"command":"echo"}}}`), nil
		}
		return nil, os.ErrNotExist
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name != "active" || entries[0].Project != active {
		t.Fatalf("active project MCP server missing: %+v", entries)
	}
}

func TestReadMCPServersClaudeCodeLocalProjectUserPrecedence(t *testing.T) {
	t.Setenv("CLAUDE_CONFIG_DIR", "")
	root := t.TempDir()
	home := filepath.Join(root, "home")
	workspace := filepath.Join(root, "workspace")
	otherWorkspace := filepath.Join(root, "other")
	for _, dir := range []string{home, workspace, otherWorkspace} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	testenv.SetHome(t, home)

	state := map[string]any{
		"projects": map[string]any{
			filepath.Join(workspace, "."): map[string]any{
				"mcpServers": map[string]any{
					"shared":     map[string]any{"command": "local-command"},
					"local-only": map[string]any{"command": "local-only-command"},
				},
			},
			otherWorkspace: map[string]any{
				"mcpServers": map[string]any{
					"other-local": map[string]any{"command": "must-not-appear"},
				},
			},
		},
		"mcpServers": map[string]any{
			"shared":    map[string]any{"command": "user-command"},
			"user-only": map[string]any{"command": "user-only-command"},
		},
	}
	stateData, err := json.Marshal(state)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, ".claude.json"), stateData, 0o600); err != nil {
		t.Fatal(err)
	}
	project := map[string]any{
		"mcpServers": map[string]any{
			"shared":       map[string]any{"command": "project-command"},
			"project-only": map[string]any{"command": "project-only-command"},
		},
	}
	projectData, err := json.Marshal(project)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(workspace, ".mcp.json"), projectData, 0o600); err != nil {
		t.Fatal(err)
	}

	cfg := &Config{Claw: ClawConfig{WorkspaceDir: workspace}}
	cfg.Guardrail.Connector = "claudecode"
	entries, err := cfg.ReadMCPServers()
	if err != nil {
		t.Fatal(err)
	}
	got := mcpEntriesByName(entries)
	if len(got) != 4 {
		t.Fatalf("entries = %+v, want four local/project/user entries", entries)
	}
	if got["shared"].Command != "local-command" {
		t.Fatalf("shared = %+v, want local scope to win", got["shared"])
	}
	for _, name := range []string{"local-only", "project-only", "user-only"} {
		if _, ok := got[name]; !ok {
			t.Errorf("entries = %+v, missing %q", entries, name)
		}
	}
	if _, ok := got["other-local"]; ok {
		t.Fatalf("entries = %+v, attributed a different workspace's local MCP", entries)
	}
}

func TestParseClaudeJSONScopesPreservesNativeScope(t *testing.T) {
	data := []byte(`{"mcpServers":{"user-server":{"command":"user-command"}},"projects":{"/workspace":{"mcpServers":{"local-server":{"command":"local-command"}}}}}`)
	user, projects, err := parseClaudeJSONScopes(data)
	if err != nil {
		t.Fatal(err)
	}
	if len(user) != 1 || user[0].Name != "user-server" || user[0].SourceScope != "user" {
		t.Fatalf("user entries = %+v, want user scope", user)
	}
	if len(projects) != 1 || projects[0].Name != "local-server" || projects[0].SourceScope != "local" {
		t.Fatalf("project entries = %+v, want local scope", projects)
	}
}

func TestReadMCPServersClaudeCodeDoesNotInferWorkspaceFromCWD(t *testing.T) {
	t.Setenv("CLAUDE_CONFIG_DIR", "")
	root := t.TempDir()
	home := filepath.Join(root, "home")
	workspace := filepath.Join(root, "workspace")
	for _, dir := range []string{home, workspace} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	testenv.SetHome(t, home)
	stateData, err := json.Marshal(map[string]any{
		"projects": map[string]any{
			workspace: map[string]any{
				"mcpServers": map[string]any{
					"local-only": map[string]any{"command": "must-not-appear"},
				},
			},
		},
		"mcpServers": map[string]any{
			"user-only": map[string]any{"command": "user-command"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, ".claude.json"), stateData, 0o600); err != nil {
		t.Fatal(err)
	}
	previous, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(previous) })
	if err := os.Chdir(workspace); err != nil {
		t.Fatal(err)
	}

	cfg := &Config{}
	cfg.Guardrail.Connector = "claudecode"
	entries, err := cfg.ReadMCPServers()
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name != "user-only" {
		t.Fatalf("entries = %+v, want only user scope", entries)
	}
}

func hasMCPEntry(entries []MCPServerEntry, name string) bool {
	for _, entry := range entries {
		if entry.Name == name {
			return true
		}
	}
	return false
}

func mcpEntriesByName(entries []MCPServerEntry) map[string]MCPServerEntry {
	out := make(map[string]MCPServerEntry, len(entries))
	for _, entry := range entries {
		out[entry.Name] = entry
	}
	return out
}

// containsPath is intentionally local — strings.Contains over a slice.
// Keeps this file independent of unexported helpers in claw.go.
func containsPath(paths []string, want string) bool {
	for _, p := range paths {
		if strings.EqualFold(p, want) {
			return true
		}
	}
	return false
}

// ---------------------------------------------------------------------------
// Root 1 — opencode / antigravity must NOT fall through to OpenClaw
// ---------------------------------------------------------------------------

// TestReadMCPServersForConnector_OpenCode pins that opencode reads its
// own opencode.json `mcp` map (full read parity, mcp.md M2), splitting
// the fused command argv and surfacing remote servers by URL.
func TestReadMCPServersForConnector_OpenCode(t *testing.T) {
	home := t.TempDir()
	testenv.SetHome(t, home)
	ocDir := filepath.Join(home, ".config", "opencode")
	if err := os.MkdirAll(ocDir, 0o700); err != nil {
		t.Fatal(err)
	}
	cfg := `{
	  "mcp": {
	    "fs": {"type": "local", "command": ["npx", "-y", "fs-mcp"], "environment": {"TOKEN": "x"}},
	    "api": {"type": "remote", "url": "https://example.com/mcp"}
	  }
	}`
	if err := os.WriteFile(filepath.Join(ocDir, "opencode.json"), []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}

	c := &Config{}
	entries, err := c.ReadMCPServersForConnector("opencode")
	if err != nil {
		t.Fatalf("ReadMCPServersForConnector(opencode): %v", err)
	}
	if !hasMCPEntry(entries, "fs") || !hasMCPEntry(entries, "api") {
		t.Fatalf("entries = %+v, want fs + api", entries)
	}
	for _, e := range entries {
		switch e.Name {
		case "fs":
			if e.Command != "npx" || len(e.Args) != 2 || e.Args[0] != "-y" || e.Args[1] != "fs-mcp" {
				t.Errorf("fs = %+v, want command=npx args=[-y fs-mcp]", e)
			}
			if e.Env["TOKEN"] != "x" || e.Transport != "local" {
				t.Errorf("fs = %+v, want env TOKEN=x, transport=local", e)
			}
		case "api":
			if e.URL != "https://example.com/mcp" || e.Transport != "remote" {
				t.Errorf("api = %+v, want url + transport=remote", e)
			}
		}
	}
}

func TestReadMCPServersOpenCodeV2PrecedenceJSONCAndUnsupportedLegacyOverride(t *testing.T) {
	home := t.TempDir()
	testenv.SetHome(t, home)
	t.Setenv("OPENCODE_CONFIG", "")
	t.Setenv("OPENCODE_CONFIG_DIR", "")
	t.Setenv("OPENCODE_CONFIG_CONTENT", "")
	globalDir := filepath.Join(home, ".config", "opencode")
	if err := os.MkdirAll(globalDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(globalDir, "config.json"), []byte(`{
		// global layer
		"mcp": {"shared": {"type": "local", "command": ["global"}},},
	}`), 0o600); err != nil {
		t.Fatal(err)
	}
	explicit := filepath.Join(home, "explicit.jsonc")
	if err := os.WriteFile(explicit, []byte(`{"mcp":{"shared":{"command":["explicit"]}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("OPENCODE_CONFIG", explicit)
	workspace := filepath.Join(home, "workspace")
	projectDir := filepath.Join(workspace, ".opencode")
	if err := os.MkdirAll(projectDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(workspace, "opencode.json"), []byte(`{"mcp":{"shared":{"command":["project"]}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(projectDir, "opencode.jsonc"), []byte(`{"mcp":{"shared":{"command":["project-directory"]}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	homeComponent := filepath.Join(home, ".opencode")
	if err := os.MkdirAll(homeComponent, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(homeComponent, "opencode.json"), []byte(`{"mcp":{"shared":{"command":["home-directory"]}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	customDir := filepath.Join(home, "custom")
	if err := os.MkdirAll(customDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(customDir, "opencode.json"), []byte(`{"mcp":{"shared":{"command":["custom-directory"]}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("OPENCODE_CONFIG_DIR", customDir)
	t.Setenv("OPENCODE_CONFIG_CONTENT", `{"mcp":{"shared":{"enabled":false}}}`)

	entries, err := readMCPServersOpenCode(workspace)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		t.Fatalf("entries = %+v, want one merged server", entries)
	}
	entry := entries[0]
	if entry.Command != "custom-directory" || entry.Disabled {
		t.Fatalf("entry = %+v, want V2 to ignore the unsupported legacy enabled-only override", entry)
	}
	if entry.Source != filepath.Join(customDir, "opencode.json") || entry.SourceScope != "custom-directory" {
		t.Fatalf("provenance = (%q, %q), want the last supported server declaration", entry.Source, entry.SourceScope)
	}

	resolution := resolveOpenCodeConfig(workspace)
	positions := map[string]int{}
	for index, layer := range resolution.Layers {
		if _, exists := positions[layer.Scope]; !exists {
			positions[layer.Scope] = index
		}
	}
	if (positions["project-directory"] >= positions["home-directory"] || positions["home-directory"] >= positions["custom-directory"]) || positions["custom-directory"] >= positions["inline"] {
		t.Fatalf("layer positions = %+v, want project < home < custom < inline", positions)
	}
	var remote, managed bool
	for _, source := range resolution.Unverified {
		remote = remote || source.Scope == "remote"
		managed = managed || source.Scope == "managed-enterprise"
	}
	if !remote || !managed {
		t.Fatalf("unverified sources = %+v, want remote and managed-enterprise", resolution.Unverified)
	}
}

// TestReadMCPServersForConnector_OpenCodeNeverReadsOpenClaw is the
// Root-1 regression: opencode must read its own config, never
// ~/.openclaw/openclaw.json, even when OpenClaw has servers and
// opencode has none.
func TestReadMCPServersForConnector_OpenCodeNeverReadsOpenClaw(t *testing.T) {
	home := t.TempDir()
	testenv.SetHome(t, home)
	clawDir := filepath.Join(home, ".openclaw")
	if err := os.MkdirAll(clawDir, 0o700); err != nil {
		t.Fatal(err)
	}
	clawCfg := `{"mcp": {"servers": {"leaked": {"command": "do-not-show"}}}}`
	clawPath := filepath.Join(clawDir, "openclaw.json")
	if err := os.WriteFile(clawPath, []byte(clawCfg), 0o600); err != nil {
		t.Fatal(err)
	}

	c := &Config{}
	c.Claw.ConfigFile = clawPath
	entries, err := c.ReadMCPServersForConnector("opencode")
	if err != nil {
		t.Fatalf("err: %v", err)
	}
	if hasMCPEntry(entries, "leaked") {
		t.Fatalf("opencode leaked OpenClaw's server: %+v", entries)
	}
	if len(entries) != 0 {
		t.Fatalf("entries = %+v, want empty (no opencode.json present)", entries)
	}
}

func TestReadMCPServersForConnector_AntigravityReadsNativeMCP(t *testing.T) {
	home := t.TempDir()
	testenv.SetHome(t, home)
	workspace := filepath.Join(home, "repo")
	if err := os.MkdirAll(filepath.Join(home, ".gemini", "config"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(workspace, ".agents"), 0o700); err != nil {
		t.Fatal(err)
	}

	global := `{
	  "mcpServers": {
	    "remote-server-url": {
	      "serverUrl": "https://mcp.example.com/mcp/",
	      "headers": {"Authorization": "Bearer ${TOKEN}"},
	      "authProviderType": "oauth",
	      "oauth": {"scopes": ["repo"]},
	      "disabled": true,
	      "disabledTools": ["unsafe_tool"]
	    },
	    "remote-url": {"url": "https://compat.example.com/mcp/"},
	    "local": {
	      "command": "node",
	      "args": ["server.js", "--stdio"],
	      "env": {"TOKEN": "redacted"},
	      "cwd": "/workspace/project"
	    }
	  }
	}`
	if err := os.WriteFile(filepath.Join(home, ".gemini", "config", "mcp_config.json"), []byte(global), 0o600); err != nil {
		t.Fatal(err)
	}
	workspaceMCP := `{"mcpServers":{"workspace-local":{"command":"python","args":["-m","mcp_server"]}}}`
	if err := os.WriteFile(filepath.Join(workspace, ".agents", "mcp_config.json"), []byte(workspaceMCP), 0o600); err != nil {
		t.Fatal(err)
	}

	c := &Config{}
	c.Claw.WorkspaceDir = workspace
	entries, err := c.ReadMCPServersForConnector("antigravity")
	if err != nil {
		t.Fatalf("ReadMCPServersForConnector(antigravity): %v", err)
	}
	byName := mcpEntriesByName(entries)

	if got := byName["remote-server-url"].URL; got != "https://mcp.example.com/mcp/" {
		t.Fatalf("remote-server-url URL=%q", got)
	}
	remote := byName["remote-server-url"]
	if remote.Headers["Authorization"] != "Bearer ${TOKEN}" || remote.AuthProviderType != "oauth" || !remote.Disabled {
		t.Fatalf("remote-server-url metadata = %+v", remote)
	}
	if len(remote.DisabledTools) != 1 || remote.DisabledTools[0] != "unsafe_tool" {
		t.Fatalf("remote-server-url disabled tools = %v", remote.DisabledTools)
	}
	if scopes, _ := remote.OAuth["scopes"].([]any); len(scopes) != 1 || scopes[0] != "repo" {
		t.Fatalf("remote-server-url oauth = %#v", remote.OAuth)
	}
	if got := byName["remote-url"].URL; got != "https://compat.example.com/mcp/" {
		t.Fatalf("remote-url URL=%q", got)
	}
	local := byName["local"]
	if local.Command != "node" || len(local.Args) != 2 || local.Args[0] != "server.js" || local.Args[1] != "--stdio" {
		t.Fatalf("local entry = %+v, want command node args [server.js --stdio]", local)
	}
	if local.Env["TOKEN"] != "redacted" {
		t.Fatalf("local env = %v", local.Env)
	}
	if local.CWD != "/workspace/project" {
		t.Fatalf("local cwd = %q", local.CWD)
	}
	if got := byName["workspace-local"].Command; got != "python" {
		t.Fatalf("workspace-local command=%q; entries=%+v", got, entries)
	}
}

func TestReadMCPServersForConnector_AntigravityRequiresPinnedWorkspace(t *testing.T) {
	home := t.TempDir()
	testenv.SetHome(t, home)
	workspace := filepath.Join(home, "repo")
	if err := os.MkdirAll(filepath.Join(workspace, ".agents"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(workspace, ".agents", "mcp_config.json"), []byte(`{"mcpServers":{"workspace-only":{"command":"x"}}}`), 0o600); err != nil {
		t.Fatal(err)
	}

	c := &Config{}
	entries, err := c.ReadMCPServersForConnector("antigravity")
	if err != nil {
		t.Fatalf("ReadMCPServersForConnector(antigravity): %v", err)
	}
	if hasMCPEntry(entries, "workspace-only") {
		t.Fatalf("antigravity read workspace MCP without a pinned workspace: %+v", entries)
	}
}

// rel-1-0-10 FX13-WIN1: an empty or whitespace-only Antigravity
// mcp_config.json lists no servers and is not a read error, so the managed
// inventory is not partial forever on an endpoint that has one. A truncated
// document stays a read error.
func TestReadMCPServersForConnector_AntigravityEmptyConfigListsNoServers(t *testing.T) {
	home := t.TempDir()
	testenv.SetHome(t, home)
	agyDir := filepath.Join(home, ".gemini", "config")
	if err := os.MkdirAll(agyDir, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(agyDir, "mcp_config.json")
	cfg := &Config{}
	for name, body := range map[string]string{"empty": "", "whitespace": " \r\n\t", "bom": "\ufeff\n"} {
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		entries, err := cfg.ReadMCPServersForConnector("antigravity")
		if err != nil || len(entries) != 0 {
			t.Fatalf("%s antigravity config: entries=%+v err=%v, want none and no error", name, entries, err)
		}
	}
	if err := os.WriteFile(path, []byte(`{"mcpServers":`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := cfg.ReadMCPServersForConnector("antigravity"); err == nil {
		t.Fatal("truncated antigravity config did not report a read error")
	}
}

func TestReadMCPServersForConnector_AntigravityMissingAndMalformedSafeNoOpenClawFallback(t *testing.T) {
	home := t.TempDir()
	testenv.SetHome(t, home)
	clawDir := filepath.Join(home, ".openclaw")
	if err := os.MkdirAll(clawDir, 0o700); err != nil {
		t.Fatal(err)
	}
	clawPath := filepath.Join(clawDir, "openclaw.json")
	if err := os.WriteFile(clawPath, []byte(`{"mcp":{"servers":{"leaked":{"command":"x"}}}}`), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg := &Config{}
	cfg.Claw.ConfigFile = clawPath
	entries, err := cfg.ReadMCPServersForConnector("antigravity")
	if err != nil {
		t.Fatalf("missing antigravity config returned error: %v", err)
	}
	if len(entries) != 0 {
		t.Fatalf("missing antigravity config entries = %+v, want empty without OpenClaw fallback", entries)
	}

	agyDir := filepath.Join(home, ".gemini", "config")
	if err := os.MkdirAll(agyDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(agyDir, "mcp_config.json"), []byte(`{"mcpServers":`), 0o600); err != nil {
		t.Fatal(err)
	}
	entries, err = cfg.ReadMCPServersForConnector("antigravity")
	if err == nil {
		t.Fatal("malformed antigravity config did not report a read error")
	}
	if hasMCPEntry(entries, "leaked") || len(entries) != 0 {
		t.Fatalf("malformed antigravity config entries = %+v, want empty without OpenClaw fallback", entries)
	}

	workspace := filepath.Join(home, "repo")
	if err := os.MkdirAll(filepath.Join(workspace, ".agents"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(workspace, ".agents", "mcp_config.json"), []byte(`{"mcpServers":{"valid":{"command":"node"}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg.Claw.WorkspaceDir = workspace
	entries, err = cfg.ReadMCPServersForConnector("antigravity")
	if err == nil || !hasMCPEntry(entries, "valid") || hasMCPEntry(entries, "leaked") {
		t.Fatalf("mixed Antigravity sources: entries=%+v err=%v, want valid entry and partial error", entries, err)
	}
	// A syntactically valid document can still have an invalid mcpServers
	// value. Keep the valid workspace entry and report the failed home read.
	if err := os.WriteFile(filepath.Join(agyDir, "mcp_config.json"), []byte(`{"mcpServers":{"broken":{"args":"invalid"}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	entries, err = cfg.ReadMCPServersForConnector("antigravity")
	if err == nil || !hasMCPEntry(entries, "valid") || hasMCPEntry(entries, "broken") {
		t.Fatalf("invalid Antigravity server: entries=%+v err=%v, want valid entry and partial error", entries, err)
	}
}

// TestSkillPluginDirs_OpenCodeAntigravityNativePaths pins the skill and
// plugin roots of both connectors; neither may fall through to OpenClaw
// paths. OpenCode loads skills (GAP-0788): its list follows the one
// agentpaths table and matches the Python mirror
// (connector_paths._opencode_skill_dirs); it has no plugin folders.
func TestSkillPluginDirs_OpenCodeAntigravityNativePaths(t *testing.T) {
	home := t.TempDir()
	testenv.SetHome(t, home)
	workspace := filepath.Join(home, "repo")
	cfg := &Config{}
	cfg.Claw.HomeDir = "/tmp/should-not-appear"
	cfg.Claw.ConfigFile = "/tmp/should-not-appear/openclaw.json"
	cfg.Claw.WorkspaceDir = workspace

	t.Setenv("OPENCODE_CONFIG_DIR", "")
	wantOpenCode := []string{
		filepath.Join(home, ".config", "opencode", "skill"),
		filepath.Join(home, ".config", "opencode", "skills"),
		filepath.Join(workspace, ".opencode", "skill"),
		filepath.Join(workspace, ".opencode", "skills"),
		filepath.Join(home, ".opencode", "skill"),
		filepath.Join(home, ".opencode", "skills"),
		filepath.Join(workspace, ".claude", "skills"),
		filepath.Join(workspace, ".agents", "skills"),
		filepath.Join(home, ".claude", "skills"),
		filepath.Join(home, ".agents", "skills"),
	}
	if dirs := cfg.SkillDirsForConnector("opencode"); strings.Join(dirs, "|") != strings.Join(wantOpenCode, "|") {
		t.Errorf("SkillDirsForConnector(opencode) = %v, want %v", dirs, wantOpenCode)
	}
	if dirs := cfg.PluginDirsForConnector("opencode"); len(dirs) != 0 {
		t.Errorf("PluginDirsForConnector(opencode) = %v, want empty", dirs)
	}

	skillDirs := cfg.SkillDirsForConnector("antigravity")
	for _, want := range []string{
		filepath.Join(home, ".gemini", "config", "skills"),
		filepath.Join(workspace, ".agents", "skills"),
		filepath.Join(workspace, ".agent", "skills"),
	} {
		if !containsPath(skillDirs, want) {
			t.Errorf("SkillDirsForConnector(antigravity) missing %q; got %v", want, skillDirs)
		}
	}
	pluginDirs := cfg.PluginDirsForConnector("antigravity")
	for _, want := range []string{
		filepath.Join(home, ".gemini", "config", "plugins"),
		filepath.Join(home, ".gemini", "antigravity-cli", "plugins"),
		filepath.Join(workspace, ".agents", "plugins"),
		filepath.Join(workspace, "_agents", "plugins"),
	} {
		if !containsPath(pluginDirs, want) {
			t.Errorf("PluginDirsForConnector(antigravity) missing %q; got %v", want, pluginDirs)
		}
	}
	for _, dirs := range [][]string{skillDirs, pluginDirs} {
		for _, dir := range dirs {
			if strings.Contains(dir, "should-not-appear") {
				t.Fatalf("antigravity path leaked OpenClaw home: %v", dirs)
			}
		}
	}
}

// TestConnectorHomeDir_OpenCodeAntigravity pins the home-dir parity with
// Python connector_home: opencode → ~/.config/opencode, antigravity →
// ~/.gemini/antigravity-cli, neither the OpenClaw home_dir (claw.go:406).
func TestConnectorHomeDir_OpenCodeAntigravity(t *testing.T) {
	home := t.TempDir()
	testenv.SetHome(t, home)
	t.Setenv("OPENCODE_CONFIG_DIR", "")
	cfg := &Config{}
	cfg.Claw.HomeDir = "/tmp/openclaw-home"

	if got, want := cfg.ConnectorHomeDir("opencode"), filepath.Join(home, ".config", "opencode"); got != want {
		t.Errorf("ConnectorHomeDir(opencode) = %q, want %q", got, want)
	}
	if got, want := cfg.ConnectorHomeDir("antigravity"), filepath.Join(home, ".gemini", "antigravity-cli"); got != want {
		t.Errorf("ConnectorHomeDir(antigravity) = %q, want %q", got, want)
	}
	if got := cfg.ConnectorHomeDir("opencode"); strings.Contains(got, "openclaw-home") {
		t.Errorf("ConnectorHomeDir(opencode) leaked OpenClaw home: %q", got)
	}
	if got, want := cfg.ConnectorHomeDir("kiro"), filepath.Join(home, ".kiro"); got != want {
		t.Errorf("ConnectorHomeDir(kiro) = %q, want %q", got, want)
	}
}

func TestConnectorHomeDir_OpenCodeHonorsConfigDir(t *testing.T) {
	home := t.TempDir()
	testenv.SetHome(t, home)
	configured := filepath.Join(home, "opencode-home")
	t.Setenv("OPENCODE_CONFIG_DIR", configured)
	cfg := &Config{}

	if got := cfg.ConnectorHomeDir("opencode"); got != configured {
		t.Fatalf("ConnectorHomeDir(opencode) = %q, want OPENCODE_CONFIG_DIR %q", got, configured)
	}

	workspace := filepath.Join(home, "repo")
	cfg.Claw.WorkspaceDir = workspace
	t.Setenv("OPENCODE_CONFIG_DIR", "relative-opencode-home")
	if got, want := cfg.ConnectorHomeDir("opencode"), filepath.Join(workspace, "relative-opencode-home"); got != want {
		t.Fatalf("relative ConnectorHomeDir(opencode) = %q, want workspace-relative %q", got, want)
	}
}

func TestAMPReadsJSONCSettingsAndSkillBundledMCPWithPrecedence(t *testing.T) {
	home := t.TempDir()
	testenv.SetHome(t, home)
	workspace := filepath.Join(home, "repo")
	for _, dir := range []string{
		filepath.Join(home, ".config", "amp"),
		filepath.Join(home, ".config", "agents", "skills", "browser"),
		filepath.Join(workspace, ".amp"),
	} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	userSettings := `{
	  // Amp uses dotted top-level setting names.
	  "amp.mcpServers": {
	    "user-only": {"command": "user-mcp", "args": ["--stdio"],},
	    "shared": {"command": "user-shared"}
	  },
	}`
	if err := os.WriteFile(filepath.Join(home, ".config", "amp", "settings.jsonc"), []byte(userSettings), 0o600); err != nil {
		t.Fatal(err)
	}
	workspaceSettings := `{"amp.mcpServers":{
	  "shared":{"command":"workspace-shared"},
	  "remote":{"url":"https://example.test/mcp","headers":{"Authorization":"${TOKEN}"}}
	}}`
	if err := os.WriteFile(filepath.Join(workspace, ".amp", "settings.json"), []byte(workspaceSettings), 0o600); err != nil {
		t.Fatal(err)
	}
	skillMCP := `{
	  "skill-only":{"command":"skill-mcp"},
	  "shared":{"command":"skill-must-not-win"}
	}`
	if err := os.WriteFile(filepath.Join(home, ".config", "agents", "skills", "browser", "mcp.json"), []byte(skillMCP), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg := &Config{}
	cfg.Claw.WorkspaceDir = workspace
	entries, err := cfg.ReadMCPServersForConnector("amp")
	if err != nil {
		t.Fatal(err)
	}
	byName := mcpEntriesByName(entries)
	for _, want := range []string{"user-only", "shared", "remote", "skill-only"} {
		if _, ok := byName[want]; !ok {
			t.Fatalf("entries=%+v missing %q", entries, want)
		}
	}
	if got := byName["shared"].Command; got != "workspace-shared" {
		t.Fatalf("shared command=%q want workspace override", got)
	}
	if got := byName["remote"].Headers["Authorization"]; got != "${TOKEN}" {
		t.Fatalf("remote header=%q", got)
	}
}

func TestAMPReaderReportsInvalidSourcesAndKeepsValidServers(t *testing.T) {
	home := t.TempDir()
	testenv.SetHome(t, home)
	settingsDir := filepath.Join(home, ".config", "amp")
	skillDir := filepath.Join(home, ".agents", "skills", "notes")
	for _, dir := range []string{settingsDir, skillDir} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	good := filepath.Join(settingsDir, "settings.json")
	bad := filepath.Join(settingsDir, "settings.jsonc")
	skill := filepath.Join(skillDir, "mcp.json")
	for path, body := range map[string]string{
		good:  `{"amp.mcpServers":{"good":{"command":"node"}}}`,
		bad:   `{"amp.mcpServers":{"bad":{"args":"invalid"}}}`,
		skill: `{"skill":{"command":"uvx"}}`,
	} {
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	read := func() ([]MCPServerEntry, error) {
		return readMCPServersAMPFromHome(home, "", []string{good, bad}, []string{good})
	}
	entries, err := read()
	if err == nil || !hasMCPEntry(entries, "good") || !hasMCPEntry(entries, "skill") {
		t.Fatalf("invalid settings lost valid Amp servers: entries=%+v err=%v", entries, err)
	}
	if err := os.Remove(bad); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(skill, []byte(`{"skill":{"args":"invalid"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	entries, err = read()
	if err == nil || !hasMCPEntry(entries, "good") {
		t.Fatalf("invalid skill MCP lost valid settings: entries=%+v err=%v", entries, err)
	}
	if err := os.Remove(skill); err != nil {
		t.Fatal(err)
	}
	entries, err = read()
	if err != nil || !hasMCPEntry(entries, "good") {
		t.Fatalf("missing optional sources: entries=%+v err=%v", entries, err)
	}
}

func TestAMPSkillAndPluginDiscoveryHonorsSettings(t *testing.T) {
	home := t.TempDir()
	testenv.SetHome(t, home)
	workspace := filepath.Join(home, "repo")
	custom := filepath.Join(home, "team-skills")
	pluginSkills := filepath.Join(home, ".config", "amp", "plugins", "team-plugin", "skills")
	for _, dir := range []string{
		filepath.Join(workspace, ".amp"),
		custom,
		pluginSkills,
	} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	settings := `{
	  "amp.skills.path": "` + strings.ReplaceAll(custom, `\`, `\\`) + `",
	  "amp.skills.disableClaudeCodeSkills": true
	}`
	if err := os.WriteFile(filepath.Join(workspace, ".amp", "settings.jsonc"), []byte(settings), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg := &Config{}
	cfg.Claw.WorkspaceDir = workspace
	skills := cfg.SkillDirsForConnector("amp")
	for _, want := range []string{
		filepath.Join(home, ".config", "agents", "skills"),
		filepath.Join(home, ".agents", "skills"),
		filepath.Join(home, ".config", "amp", "skills"),
		filepath.Join(workspace, ".agents", "skills"),
		custom,
		pluginSkills,
	} {
		if !containsPath(skills, want) {
			t.Errorf("Amp skills=%v missing %q", skills, want)
		}
	}
	for _, path := range skills {
		if strings.Contains(path, filepath.Join(".claude", "skills")) {
			t.Fatalf("Claude skill path present despite disable setting: %v", skills)
		}
	}
	plugins := cfg.PluginDirsForConnector("amp")
	for _, want := range []string{
		filepath.Join(home, ".config", "amp", "plugins"),
		filepath.Join(workspace, ".amp", "plugins"),
	} {
		if !containsPath(plugins, want) {
			t.Errorf("Amp plugins=%v missing %q", plugins, want)
		}
	}
	if got, want := cfg.ConnectorHomeDir("amp"), filepath.Join(home, ".config", "amp"); got != want {
		t.Fatalf("ConnectorHomeDir(amp)=%q want %q", got, want)
	}
}

func TestAMPClaudePluginCacheSkillsFollowDisableSetting(t *testing.T) {
	home := t.TempDir()
	testenv.SetHome(t, home)
	workspace := filepath.Join(home, "repo")
	settingsDir := filepath.Join(workspace, ".amp")
	cachedSkills := filepath.Join(
		home,
		".claude",
		"plugins",
		"cache",
		"marketplace",
		"review-plugin",
		"1.2.3",
		"skills",
	)
	for _, dir := range []string{settingsDir, cachedSkills} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}

	if skills := ampSkillDirs(home, workspace); !containsPath(skills, cachedSkills) {
		t.Fatalf("Amp skills=%v missing Claude plugin-cache skills %q", skills, cachedSkills)
	}

	settings := `{"amp.skills.disableClaudeCodeSkills":true}`
	if err := os.WriteFile(filepath.Join(settingsDir, "settings.json"), []byte(settings), 0o600); err != nil {
		t.Fatal(err)
	}
	skills := ampSkillDirs(home, workspace)
	if containsPath(skills, cachedSkills) {
		t.Fatalf("Claude plugin-cache skills present despite disable setting: %v", skills)
	}
	for _, path := range skills {
		if strings.Contains(path, filepath.Join(".claude", "skills")) {
			t.Fatalf("Claude skill path present despite disable setting: %v", skills)
		}
	}
}

func TestAMPSettingsReaderRejectsSymlinkAndOversize(t *testing.T) {
	t.Run("symlink", func(t *testing.T) {
		root := t.TempDir()
		target := filepath.Join(root, "target.json")
		link := filepath.Join(root, "settings.json")
		if err := os.WriteFile(
			target,
			[]byte(`{"amp.skills.disableClaudeCodeSkills":true}`),
			0o600,
		); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, link); err != nil {
			t.Skipf("symlink unavailable: %v", err)
		}
		if _, err := readJSONObjectJSONC(link); err == nil {
			t.Fatal("Amp settings reader followed a symlink")
		}
	})

	t.Run("oversize", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "settings.json")
		if err := os.WriteFile(path, make([]byte, ampSettingsReadLimit+1), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := readJSONObjectJSONC(path); err == nil {
			t.Fatalf("Amp settings reader accepted a file larger than %d bytes", ampSettingsReadLimit)
		}
	})
}

func TestAMPSkillSettingsPreferJSONAndFallBackToJSONC(t *testing.T) {
	home := t.TempDir()
	testenv.SetHome(t, home)
	configDir := filepath.Join(home, ".config", "amp")
	if err := os.MkdirAll(configDir, 0o700); err != nil {
		t.Fatal(err)
	}
	jsonSkills := filepath.Join(home, "json-skills")
	jsoncSkills := filepath.Join(home, "jsonc-skills")
	jsonSettings := `{
	  "amp.skills.path": "` + strings.ReplaceAll(jsonSkills, `\`, `\\`) + `",
	  "amp.skills.disableClaudeCodeSkills": true
	}`
	jsoncSettings := `{
	  "amp.skills.path": "` + strings.ReplaceAll(jsoncSkills, `\`, `\\`) + `",
	  "amp.skills.disableClaudeCodeSkills": false
	}`
	jsonPath := filepath.Join(configDir, "settings.json")
	jsoncPath := filepath.Join(configDir, "settings.jsonc")
	if err := os.WriteFile(jsonPath, []byte(jsonSettings), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(jsoncPath, []byte(jsoncSettings), 0o600); err != nil {
		t.Fatal(err)
	}

	skills := ampSkillDirs(home, "")
	if !containsPath(skills, jsonSkills) || containsPath(skills, jsoncSkills) {
		t.Fatalf("both settings files skills=%v; want JSON only", skills)
	}
	for _, path := range skills {
		if strings.Contains(path, filepath.Join(".claude", "skills")) {
			t.Fatalf("JSON disable setting did not win: %v", skills)
		}
	}

	if err := os.Remove(jsonPath); err != nil {
		t.Fatal(err)
	}
	skills = ampSkillDirs(home, "")
	if !containsPath(skills, jsoncSkills) || containsPath(skills, jsonSkills) {
		t.Fatalf("JSON absent skills=%v; want JSONC fallback only", skills)
	}
	if !containsPath(skills, filepath.Join(home, ".claude", "skills")) {
		t.Fatalf("JSONC fallback disable setting was not applied: %v", skills)
	}
}

func TestHermesSurfacesHonorHermesHome(t *testing.T) {
	hermesHome := filepath.Join(t.TempDir(), "Hermes Home")
	t.Setenv("HERMES_HOME", hermesHome)
	configPath := filepath.Join(hermesHome, "config.yaml")
	if err := os.MkdirAll(hermesHome, 0o700); err != nil {
		t.Fatal(err)
	}
	configYAML := []byte("mcp_servers:\n  native-windows:\n    command: hermes-mcp\nmcp:\n  servers:\n    legacy-dc:\n      command: legacy-mcp\n")
	if err := os.WriteFile(configPath, configYAML, 0o600); err != nil {
		t.Fatal(err)
	}

	cfg := &Config{}
	if got := cfg.ConnectorHomeDir("hermes"); got != hermesHome {
		t.Errorf("ConnectorHomeDir(hermes) = %q, want %q", got, hermesHome)
	}
	if got, want := cfg.SkillDirsForConnector("hermes"), filepath.Join(hermesHome, "skills"); len(got) != 1 || got[0] != want {
		t.Errorf("SkillDirsForConnector(hermes) = %v, want [%q]", got, want)
	}
	plugins := cfg.PluginDirsForConnector("hermes")
	if want := filepath.Join(hermesHome, "plugins"); !containsPath(plugins, want) {
		t.Errorf("PluginDirsForConnector(hermes) = %v, missing %q", plugins, want)
	}
	entries, err := cfg.ReadMCPServersForConnector("hermes")
	if err != nil {
		t.Fatalf("ReadMCPServersForConnector(hermes): %v", err)
	}
	if got := mcpEntriesByName(entries)["native-windows"].Command; got != "hermes-mcp" {
		t.Fatalf("Hermes MCP command = %q, want hermes-mcp; entries=%+v", got, entries)
	}
	if got := mcpEntriesByName(entries)["legacy-dc"].Command; got != "legacy-mcp" {
		t.Fatalf("legacy Hermes MCP command = %q, want legacy-mcp; entries=%+v", got, entries)
	}
}

// ---------------------------------------------------------------------------
// Root 3 (Go side) — phantom-openclaw primitive
// ---------------------------------------------------------------------------

// TestHasConnectorConfigured pins the Go mirror of Python's
// has_connector_configured() (mcp.md M1). It must distinguish a
// genuinely-unconfigured install from an explicit one.
func TestHasConnectorConfigured(t *testing.T) {
	var nilCfg *Config
	if nilCfg.HasConnectorConfigured() {
		t.Error("nil cfg must report no connector configured")
	}

	empty := &Config{}
	if empty.HasConnectorConfigured() {
		t.Error("all-empty config must NOT report a configured connector (phantom-openclaw root)")
	}
	if got := empty.activeConnector(); got != "" {
		t.Errorf("activeConnector() = %q, want none", got)
	}

	withConn := &Config{}
	withConn.Guardrail.Connector = "opencode"
	if !withConn.HasConnectorConfigured() {
		t.Error("explicit guardrail.connector must report configured")
	}

	withMode := &Config{}
	withMode.Claw.Mode = "openclaw"
	if !withMode.HasConnectorConfigured() {
		t.Error("explicit claw.mode must report configured")
	}

	whitespace := &Config{}
	whitespace.Guardrail.Connector = "   "
	if whitespace.HasConnectorConfigured() {
		t.Error("whitespace-only connector must be treated as unset")
	}
	whitespace.Guardrail.Connectors = map[string]PerConnectorGuardrailConfig{"   ": {}}
	if whitespace.HasConnectorConfigured() {
		t.Error("whitespace-only connector map key must be treated as unset")
	}

	multi := &Config{}
	multi.Guardrail.Connectors = map[string]PerConnectorGuardrailConfig{"codex": {}}
	if !multi.HasConnectorConfigured() {
		t.Error("populated guardrail.connectors map must report configured")
	}
}

// GAP-0219: the managed enumerator read a project .mcp.json that did not
// parse, or a server whose fields had the wrong type, as no servers, so its
// servers silently stayed out of admission. The strict reader fails and
// names the file; the per-user reader keeps skipping such a file.
func TestClaudeStateMCPServersRefusesAServerListThatDoesNotParse(t *testing.T) {
	project := filepath.Join(t.TempDir(), "proj")
	state := func(local string) []byte {
		data, err := json.Marshal(map[string]any{"projects": map[string]any{project: json.RawMessage(local)}})
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	for name, file := range map[string]string{
		"not json":          `{"mcpServers":{"x":`,
		"args not an array": `{"mcpServers":{"x":{"command":"npx","args":"-y pkg"}}}`,
	} {
		_, err := ClaudeStateMCPServers(state(`{}`), func(string) ([]byte, error) { return []byte(file), nil })
		var fileErr *MCPFileParseError
		if !errors.As(err, &fileErr) || fileErr.Path != filepath.Join(project, ".mcp.json") {
			t.Errorf("%s: err %v, want a parse error naming the project .mcp.json", name, err)
		}
	}
	if _, err := ClaudeStateMCPServers(state(`{"mcpServers":{"x":{"command":"npx","env":"A=1"}}}`), nil); err == nil {
		t.Error("a local-scope server whose env is not a map was read as no servers")
	}
	if _, err := ClaudeStateMCPServers([]byte(`{"mcpServers":{"x":{"command":7}}}`), nil); err == nil {
		t.Error("a user-scope server whose command is a number was read as no servers")
	}
	servers, err := ClaudeStateMCPServers(state(`{}`), func(string) ([]byte, error) { return []byte(" \n"), nil })
	if err != nil || len(servers) != 0 {
		t.Errorf("an empty .mcp.json: %+v, %v; want no servers", servers, err)
	}
	lenient, err := claudeStateProjectServers(map[string]any{"projects": map[string]any{project: map[string]any{}}},
		func(string) ([]byte, error) { return []byte(`{"mcpServers":{"x":`), nil }, false)
	if err != nil || len(lenient) != 0 {
		t.Errorf("per-user reader: %+v, %v; want the file skipped", lenient, err)
	}
}

// OpenClaw reads openclaw.json as JSON5. A file it runs on must still name the
// workspace and extra skill directories the scanner watches, and a file that
// is neither JSON nor JSON5 keeps the defaults.
func TestSkillDirs_OpenClawReadsJSON5Config(t *testing.T) {
	for name, tc := range map[string]struct {
		body          string
		wantWorkspace bool
	}{
		"strict JSON": {`{"agents":{"defaults":{"workspace":"WS"}},"skills":{"load":{"extraDirs":["EXTRA"]}}}`, true},
		"JSON5 with comments, bare keys, single quotes and trailing commas": {
			"// OpenClaw accepts JSON5\n{ agents: { defaults: { workspace: 'WS', }, }, skills: { load: { extraDirs: ['EXTRA',], }, }, gateway: { port: 0x7077 }, }\n", true,
		},
		"broken file keeps the defaults": {"{ agents: { defaults: { workspace: 'WS' ", false},
	} {
		t.Run(name, func(t *testing.T) {
			homeDir := t.TempDir()
			workspace := filepath.Join(homeDir, "custom-workspace")
			extra := filepath.Join(homeDir, "extra-skills")
			// The paths sit inside quoted strings, so a Windows path needs its
			// backslashes doubled to be the same path after JSON or JSON5 reads it.
			escape := func(p string) string { return strings.ReplaceAll(p, `\`, `\\`) }
			body := strings.NewReplacer("WS", escape(workspace), "EXTRA", escape(extra)).Replace(tc.body)
			configFile := filepath.Join(homeDir, "openclaw.json")
			if err := os.WriteFile(configFile, []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
			cfg := &Config{}
			cfg.Claw.Mode = "openclaw"
			cfg.Claw.HomeDir = homeDir
			cfg.Claw.ConfigFile = configFile

			dirs := cfg.SkillDirs()
			if got := containsPath(dirs, filepath.Join(workspace, "skills")); got != tc.wantWorkspace {
				t.Errorf("workspace skills dir listed = %v, want %v; dirs %v", got, tc.wantWorkspace, dirs)
			}
			if got := containsPath(dirs, extra); got != tc.wantWorkspace {
				t.Errorf("extra dir listed = %v, want %v; dirs %v", got, tc.wantWorkspace, dirs)
			}
			if !containsPath(dirs, filepath.Join(homeDir, "skills")) {
				t.Errorf("home skills dir missing; dirs %v", dirs)
			}
		})
	}
}

// The connector patches claw.config_file, else <claw.home_dir>/openclaw.json;
// a config_file left at its default follows a moved home_dir.
func TestOpenClawConfigPath(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	def := filepath.Join(home, ".openclaw")
	srv := filepath.Clean("/srv/oc")
	cases := []struct{ homeDir, configFile, wantHome, wantConfig string }{
		{"", "", def, filepath.Join(def, "openclaw.json")},
		{"~/.openclaw", "~/.openclaw/openclaw.json", def, filepath.Join(def, "openclaw.json")},
		{"/srv/oc", "~/.openclaw/openclaw.json", srv, filepath.Join(srv, "openclaw.json")},
		{"/srv/oc", "", srv, filepath.Join(srv, "openclaw.json")},
		{"/srv/oc", "/etc/oc/main.json", srv, filepath.Clean("/etc/oc/main.json")},
		{"~/.openclaw", "~/custom/openclaw.json", def, filepath.Join(home, "custom", "openclaw.json")},
	}
	for _, tc := range cases {
		cfg := &Config{Claw: ClawConfig{HomeDir: tc.homeDir, ConfigFile: tc.configFile}}
		if got := cfg.OpenClawHome(); got != tc.wantHome {
			t.Errorf("OpenClawHome(%q) = %q, want %q", tc.homeDir, got, tc.wantHome)
		}
		if got := cfg.OpenClawConfigPath(); got != tc.wantConfig {
			t.Errorf("OpenClawConfigPath(%q, %q) = %q, want %q", tc.homeDir, tc.configFile, got, tc.wantConfig)
		}
	}
}
