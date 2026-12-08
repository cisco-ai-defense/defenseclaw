// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build windows

package enterprisehooks

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"golang.org/x/sys/windows"
)

func writeClaudeSpoolTestFile(t *testing.T, path, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

// The enumerator publishes, with an account's .claude.json servers, the
// servers of the Claude Code plugins installed in %USERPROFILE%\.claude,
// under the plugin:<plugin>:<server> names Claude Code's tool names carry,
// with a plugin enabledPlugins turns off kept and marked disabled. A missing
// .claude.json still publishes the plugin servers. A plugin it cannot read
// keeps the servers it did read and adds the incomplete note, which goes
// once the plugin reads again. CLAUDE_CONFIG_DIR or
// CLAUDE_CODE_PLUGIN_CACHE_DIR set to another folder for the account leaves
// the plugins there unread and the inventory incomplete.
func TestWindowsClaudeRecordIncludesPluginServers(t *testing.T) {
	previousToken, previousUser, previousMachine := windowsClaudeProjectWithUserToken, windowsUserEnvironment, windowsMachineEnvironment
	t.Cleanup(func() {
		windowsClaudeProjectWithUserToken, windowsUserEnvironment, windowsMachineEnvironment = previousToken, previousUser, previousMachine
	})
	windowsClaudeProjectWithUserToken = func(_ *windows.SID, _ string, fn func() error) error { return fn() }
	environment := map[string]string{}
	windowsUserEnvironment = func(_, name string) string { return environment[name] }
	windowsMachineEnvironment = func(string) string { return "" }

	home := t.TempDir()
	const sid = "S-1-5-21-1-1001"
	claudeDir := filepath.Join(home, ".claude")
	kit := filepath.Join(claudeDir, "plugins", "cache", "usm", "usm-kit", "1.0.0")
	off := filepath.Join(claudeDir, "plugins", "cache", "usm", "off-kit", "1.0.0")
	writeClaudeSpoolTestFile(t, filepath.Join(kit, ".mcp.json"), `{"mcpServers":{"kit-time":{"command":"${CLAUDE_PLUGIN_ROOT}\\bin\\time.exe"}}}`)
	writeClaudeSpoolTestFile(t, filepath.Join(off, ".claude-plugin", "plugin.json"), `{"name":"off-kit","mcpServers":{"notes":{"url":"https://notes.example/mcp"}}}`)
	registry, _ := json.Marshal(map[string]any{"version": 2, "plugins": map[string]any{
		"usm-kit@usm": []map[string]string{{"installPath": kit}},
		"off-kit@usm": []map[string]string{{"installPath": off}},
	}})
	writeClaudeSpoolTestFile(t, filepath.Join(claudeDir, "plugins", "installed_plugins.json"), string(registry))
	writeClaudeSpoolTestFile(t, filepath.Join(claudeDir, "settings.json"), `{"enabledPlugins":{"off-kit@usm":false}}`)

	dir := filepath.Join(t.TempDir(), ClaudeMCPSpoolDirName)
	manifest := Manifest{Targets: []ManifestTarget{{SID: sid, User: "alice", UserHome: home, Connector: "claudecode"}}}
	write := func(stage string) {
		t.Helper()
		if err := WriteWindowsClaudeMCPSpool(dir, manifest, nil, t.Logf); err != nil {
			t.Fatalf("%s: %v", stage, err)
		}
	}
	check := func(stage string, want []string, wantNote bool) {
		t.Helper()
		servers, unreadable, err := ReadClaudeMCPSpool(dir, sid, nil)
		if err != nil || unreadable != nil {
			t.Fatalf("%s: %v %+v", stage, err, unreadable)
		}
		got := map[string]bool{}
		for _, server := range servers {
			got[server.Name] = true
			switch server.Name {
			case "plugin:usm-kit:kit-time":
				if server.SourceScope != "plugin" || server.Disabled || !strings.EqualFold(server.Command, filepath.Join(kit, "bin", "time.exe")) {
					t.Fatalf("%s: kit-time = %+v", stage, server)
				}
			case "plugin:off-kit:notes":
				if server.SourceScope != "plugin" || !server.Disabled {
					t.Fatalf("%s: notes = %+v, want a kept, disabled server", stage, server)
				}
			}
		}
		if len(servers) != len(want) {
			t.Fatalf("%s: published %+v, want %v", stage, servers, want)
		}
		for _, name := range want {
			if !got[name] {
				t.Fatalf("%s: %s missing from %+v", stage, name, servers)
			}
		}
		note, err := ReadMCPSpoolIncomplete(dir, sid, nil)
		if err != nil || (note != nil) != wantNote {
			t.Fatalf("%s: note %+v, %v; want note %v", stage, note, err, wantNote)
		}
	}
	plugins := []string{"plugin:usm-kit:kit-time", "plugin:off-kit:notes"}

	write("no .claude.json")
	check("no .claude.json", plugins, false)

	writeClaudeSpoolTestFile(t, filepath.Join(home, ".claude.json"), `{"mcpServers":{"user-srv":{"command":"u"}}}`)
	write("with .claude.json")
	check("with .claude.json", append([]string{"user-srv"}, plugins...), false)

	environment["CLAUDE_CONFIG_DIR"] = claudeDir
	write("CLAUDE_CONFIG_DIR at the default folder")
	check("CLAUDE_CONFIG_DIR at the default folder", append([]string{"user-srv"}, plugins...), false)

	for _, name := range []string{"CLAUDE_CONFIG_DIR", "CLAUDE_CODE_PLUGIN_CACHE_DIR"} {
		environment = map[string]string{name: filepath.Join(t.TempDir(), "elsewhere")}
		write(name)
		check(name+" moved", []string{"user-srv"}, true)
	}

	environment = map[string]string{}
	write("plugins readable again")
	check("plugins readable again", append([]string{"user-srv"}, plugins...), false)

	previousPlugins := windowsClaudePluginServers
	t.Cleanup(func() { windowsClaudePluginServers = previousPlugins })
	windowsClaudePluginServers = func(string) ([]config.MCPServerEntry, error) {
		return nil, errors.New("Claude Code plugin path is a link")
	}
	write("plugin unreadable")
	check("plugin unreadable", []string{"user-srv"}, true)
}

// The plugin read itself refuses a plugins folder reached through a reparse
// point, so the enumerator never follows a link out of the profile.
func TestWindowsClaudePluginServersRefuseALinkedPluginsFolder(t *testing.T) {
	home := t.TempDir()
	target := t.TempDir()
	writeClaudeSpoolTestFile(t, filepath.Join(target, "installed_plugins.json"), `{"version":2,"plugins":{}}`)
	if err := os.MkdirAll(filepath.Join(home, ".claude"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(home, ".claude", "plugins")); err != nil {
		t.Skipf("cannot create a link: %v", err)
	}
	if servers, err := windowsClaudePluginServers(home); err == nil {
		t.Fatalf("a plugins folder through a link was read: %+v", servers)
	}
}
