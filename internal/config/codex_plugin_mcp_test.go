// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
)

func writeCodexPluginTestFile(t *testing.T, path, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

// writeCodexPluginVersion lays out
// .codex/plugins/cache/<marketplace>/<plugin>/<version> as Codex does.
func writeCodexPluginVersion(t *testing.T, home, marketplace, plugin, version string, files map[string]string) string {
	t.Helper()
	root := filepath.Join(home, ".codex", "plugins", "cache", marketplace, plugin, version)
	for rel, body := range files {
		writeCodexPluginTestFile(t, filepath.Join(root, filepath.FromSlash(rel)), body)
	}
	return root
}

// writeRealCodexPluginLayout mirrors the openai-bundled plugins of a Codex
// desktop install: unified-computer-use bundles cua_repl, codex-app-tools
// bundles codex_app with enabled = false, computer-use ships skills only.
func writeRealCodexPluginLayout(t *testing.T, home string) {
	t.Helper()
	writeCodexPluginVersion(t, home, "openai-bundled", "unified-computer-use", "26.1123.101703", map[string]string{
		".codex-plugin/plugin.json": `{"name":"unified-computer-use","version":"26.1123.101703","mcpServers":"./.mcp.json"}`,
		".mcp.json": `{"mcpServers":{"cua_repl":{"command":"/Applications/ChatGPT.app/Contents/Resources/cua_node/bin/node_repl",` +
			`"args":["--require-browser-access"],"enabled":true,"enabled_tools":["js","js_reset"],"env":{"TOKEN":"secret"},"env_vars":["PIPE"]}}}`,
	})
	writeCodexPluginVersion(t, home, "openai-bundled", "codex-app-tools", "26.1123.101703", map[string]string{
		".codex-plugin/plugin.json": `{"name":"codex-app-tools","version":"26.1123.101703","mcpServers":"./.mcp.json"}`,
		".mcp.json": `{"mcpServers":{"codex_app":{"command":"/x/scripts/launch_codex_app_tools_mcp","cwd":"/x","args":["./server.mjs"],` +
			`"enabled":false,"tools":{"create_thread":{"approval_mode":"prompt"}}}}}`,
	})
	writeCodexPluginVersion(t, home, "openai-bundled", "computer-use", "1.0.1002056", map[string]string{
		".codex-plugin/plugin.json": `{"name":"computer-use","version":"1.0.1002056","skills":"./skills/"}`,
	})
	writeCodexPluginVersion(t, home, "openai-curated-remote", "github", "0.1.13", map[string]string{
		".codex-plugin/plugin.json": `{"name":"github","version":"0.1.13","apps":"./.app.json"}`,
		".app.json":                 `{"apps":{"github":{"id":"connector_x","required":true}}}`,
	})
}

const realCodexPluginConfig = `
[plugins."unified-computer-use@openai-bundled"]
enabled = true

[plugins."codex-app-tools@openai-bundled"]
enabled = true

[plugins."computer-use@openai-bundled"]
enabled = true

[mcp_servers.sam-codex-smoke]
command = "/opt/homebrew/bin/python3"
args = ["/private/tmp/sam-cursor-smoke/server.py"]
`

func codexEntriesByName(entries []MCPServerEntry) map[string]MCPServerEntry {
	out := make(map[string]MCPServerEntry, len(entries))
	for _, entry := range entries {
		out[entry.Name] = entry
	}
	return out
}

func TestReadCodexPluginMCPServersRealLayout(t *testing.T) {
	home := t.TempDir()
	writeRealCodexPluginLayout(t, home)
	writeCodexPluginTestFile(t, filepath.Join(home, ".codex", "config.toml"), realCodexPluginConfig)

	entries, err := ReadCodexPluginMCPServersUnderHome(home)
	if err != nil {
		t.Fatal(err)
	}
	byName := codexEntriesByName(entries)
	if len(entries) != 2 {
		t.Fatalf("entries = %+v, want cua_repl and codex_app only", entries)
	}
	cua := byName["cua_repl"]
	if cua.SourceScope != "plugin" || cua.Disabled || filepath.Base(cua.Command) != "node_repl" ||
		!strings.HasSuffix(cua.Source, filepath.Join("unified-computer-use", "26.1123.101703", ".mcp.json")) {
		t.Fatalf("cua_repl = %+v", cua)
	}
	app := byName["codex_app"]
	if app.SourceScope != "plugin" || !app.Disabled || filepath.Base(app.Command) != "launch_codex_app_tools_mcp" {
		t.Fatalf("codex_app = %+v, want a kept, disabled plugin server", app)
	}
}

// config.toml's [plugins."<id>".mcp_servers.<key>] enabled overrides the
// bundled enabled either way, and its absence keeps the bundled value
// (apply_plugin_mcp_server_enablement in codex-rs/core-plugins).
func TestReadCodexPluginMCPServersHonorsPerServerEnablement(t *testing.T) {
	home := t.TempDir()
	writeRealCodexPluginLayout(t, home)
	writeCodexPluginVersion(t, home, "openai-bundled", "codex-app-tools", "26.1123.101703", map[string]string{
		".mcp.json": `{"mcpServers":{"codex_app":{"command":"/x/launch","enabled":false},` +
			`"codex_notes":{"command":"/x/notes","enabled":false},"codex_time":{"command":"/x/time"}}}`,
	})
	writeCodexPluginTestFile(t, filepath.Join(home, ".codex", "config.toml"), realCodexPluginConfig+`
[plugins."codex-app-tools@openai-bundled".mcp_servers.codex_app]
enabled = true

[plugins."unified-computer-use@openai-bundled".mcp_servers.cua_repl]
enabled = false

[plugins."unified-computer-use@openai-bundled".mcp_servers.codex_time]
enabled = false
`)
	entries, err := ReadCodexPluginMCPServersUnderHome(home)
	if err != nil {
		t.Fatal(err)
	}
	byName := codexEntriesByName(entries)
	for name, wantDisabled := range map[string]bool{
		"codex_app":   false, // bundled off, turned on
		"cua_repl":    true,  // bundled on, turned off
		"codex_notes": true,  // bundled off, no override
		"codex_time":  false, // bundled on; the override names another plugin
	} {
		entry, ok := byName[name]
		if !ok || entry.Disabled != wantDisabled {
			t.Fatalf("%s = %+v (listed %t), want Disabled=%t", name, entry, ok, wantDisabled)
		}
		entry.Connector = "codex"
		if WatcherAdmitsMCPServer(entry) == wantDisabled {
			t.Fatalf("%s admitted = %t, want %t", name, !wantDisabled, !wantDisabled)
		}
	}
}

func TestReadCodexPluginMCPServersOnlyEnabledPlugins(t *testing.T) {
	home := t.TempDir()
	writeRealCodexPluginLayout(t, home)
	writeCodexPluginTestFile(t, filepath.Join(home, ".codex", "config.toml"), `
[plugins."unified-computer-use@openai-bundled"]
enabled = false

[plugins."codex-app-tools@openai-bundled"]
`)
	entries, err := ReadCodexPluginMCPServersUnderHome(home)
	if err != nil || len(entries) != 0 {
		t.Fatalf("entries=%+v err=%v, want none from disabled or unflagged plugins", entries, err)
	}
	// A missing config.toml enables nothing, and is not an error.
	empty := t.TempDir()
	writeRealCodexPluginLayout(t, empty)
	if entries, err := ReadCodexPluginMCPServersUnderHome(empty); err != nil || len(entries) != 0 {
		t.Fatalf("no config: entries=%+v err=%v", entries, err)
	}
	// An enabled plugin that is not cached contributes nothing, silently.
	uncached := t.TempDir()
	writeCodexPluginTestFile(t, filepath.Join(uncached, ".codex", "config.toml"), realCodexPluginConfig)
	if entries, err := ReadCodexPluginMCPServersUnderHome(uncached); err != nil || len(entries) != 0 {
		t.Fatalf("uncached: entries=%+v err=%v", entries, err)
	}
}

// Codex loads the "local" version folder when there is one, else the
// highest version (active_plugin_version in codex-rs/core-plugin-common),
// whatever the folders' modification times say.
func TestReadCodexPluginMCPServersInlineManifestAndVersions(t *testing.T) {
	home := t.TempDir()
	writeCodexPluginTestFile(t, filepath.Join(home, ".codex", "config.toml"), "[plugins.\"kit@local\"]\nenabled = true\n")
	pluginDir := filepath.Join(home, ".codex", "plugins", "cache", "local", "kit")
	old := writeCodexPluginVersion(t, home, "local", "kit", "1.10.0", map[string]string{
		".codex-plugin/plugin.json": `{"mcpServers":{"kit.notes":{"url":"https://kit.example/mcp"}}}`,
	})
	newer := writeCodexPluginVersion(t, home, "local", "kit", "1.9.0", map[string]string{
		".codex-plugin/plugin.json": `{"mcpServers":{"old-server":{"command":"old"}}}`,
	})
	base := time.Now().Add(-time.Hour)
	for index, dir := range []string{old, newer} {
		at := base.Add(time.Duration(index) * time.Minute)
		if err := os.Chtimes(dir, at, at); err != nil {
			t.Fatal(err)
		}
	}
	entries, err := ReadCodexPluginMCPServersUnderHome(home)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name != "kit.notes" || entries[0].URL != "https://kit.example/mcp" || entries[0].SourceScope != "plugin" {
		t.Fatalf("entries = %+v, want the highest version's inline server, not the last modified one's", entries)
	}

	writeCodexPluginVersion(t, home, "local", "kit", "local", map[string]string{
		".codex-plugin/plugin.json": `{"mcpServers":{"dev":{"command":"dev"}}}`,
	})
	if entries, err := ReadCodexPluginMCPServersUnderHome(home); err != nil || len(entries) != 1 || entries[0].Name != "dev" {
		t.Fatalf("entries=%+v err=%v, want the local version's server", entries, err)
	}
	if err := os.RemoveAll(filepath.Join(pluginDir, "local")); err != nil {
		t.Fatal(err)
	}
	// The highest version is the one Codex loads even without a manifest.
	writeCodexPluginTestFile(t, filepath.Join(pluginDir, "2.0.0", "partial"), "")
	if entries, err := ReadCodexPluginMCPServersUnderHome(home); err != nil || len(entries) != 0 {
		t.Fatalf("entries=%+v err=%v, want none from the manifestless highest version", entries, err)
	}
}

func TestCodexPluginActiveVersionOrdersAsCodex(t *testing.T) {
	for _, tc := range []struct {
		versions []string
		want     string
	}{
		{[]string{"1.9.0", "1.10.0"}, "1.10.0"},
		{[]string{"1.0.0", "1.0.0-beta.2", "0.9.9"}, "1.0.0"},
		{[]string{"1.0.0-beta.10", "1.0.0-beta.2"}, "1.0.0-beta.10"},
		{[]string{"2.0.0", "local", "9.9.9"}, "local"},
		{[]string{"abc", "abd"}, "abd"},
		{[]string{"1.0.0", "bad name"}, "1.0.0"},
	} {
		dir := t.TempDir()
		for _, version := range tc.versions {
			if err := os.MkdirAll(filepath.Join(dir, version), 0o700); err != nil {
				t.Fatal(err)
			}
		}
		if got, err := codexPluginActiveVersion(dir); err != nil || got != tc.want {
			t.Errorf("codexPluginActiveVersion(%v) = %q, %v; want %q", tc.versions, got, err, tc.want)
		}
	}
}

// A server file the manifest names that is missing is reported in a form
// that does not match fs.ErrNotExist, so an inventory pass that skips absent
// sources still marks the read incomplete.
func TestReadCodexPluginMCPServersReportsMissingNamedFile(t *testing.T) {
	home := t.TempDir()
	writeCodexPluginTestFile(t, filepath.Join(home, ".codex", "config.toml"), "[plugins.\"kit@local\"]\nenabled = true\n")
	writeCodexPluginVersion(t, home, "local", "kit", "1.0.0", map[string]string{
		".codex-plugin/plugin.json": `{"mcpServers":"./servers.json"}`,
	})
	entries, err := ReadCodexPluginMCPServersUnderHome(home)
	if err == nil || errors.Is(err, fs.ErrNotExist) || len(entries) != 0 {
		t.Fatalf("entries=%+v err=%v, want a missing-file error that is not fs.ErrNotExist", entries, err)
	}
}

func TestReadCodexPluginMCPServersPartialReads(t *testing.T) {
	home := t.TempDir()
	writeRealCodexPluginLayout(t, home)
	writeCodexPluginTestFile(t, filepath.Join(home, ".codex", "config.toml"), realCodexPluginConfig)
	// codex-app-tools' MCP file is malformed: cua_repl is still returned.
	writeCodexPluginTestFile(t, filepath.Join(home, ".codex", "plugins", "cache", "openai-bundled", "codex-app-tools", "26.1123.101703", ".mcp.json"), `{`)
	entries, err := ReadCodexPluginMCPServersUnderHome(home)
	if err == nil {
		t.Fatal("malformed plugin MCP file read without an error")
	}
	if byName := codexEntriesByName(entries); len(entries) != 1 || byName["cua_repl"].Name == "" {
		t.Fatalf("entries = %+v, want cua_repl kept", entries)
	}

	escape := t.TempDir()
	writeCodexPluginTestFile(t, filepath.Join(escape, ".codex", "config.toml"), "[plugins.\"kit@local\"]\nenabled = true\n")
	writeCodexPluginVersion(t, escape, "local", "kit", "1.0.0", map[string]string{
		".codex-plugin/plugin.json": `{"mcpServers":"../../../../../outside.json"}`,
	})
	writeCodexPluginTestFile(t, filepath.Join(escape, ".codex", "outside.json"), `{"mcpServers":{"escaped":{"command":"x"}}}`)
	if entries, err := ReadCodexPluginMCPServersUnderHome(escape); err == nil || len(entries) != 0 {
		t.Fatalf("escaping mcpServers path: entries=%+v err=%v", entries, err)
	}
}

func TestReadCodexPluginMCPServersRefusesLinkedPluginFolder(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink creation needs a privilege on Windows")
	}
	home := t.TempDir()
	writeCodexPluginTestFile(t, filepath.Join(home, ".codex", "config.toml"), "[plugins.\"kit@local\"]\nenabled = true\n")
	elsewhere := t.TempDir()
	writeCodexPluginTestFile(t, filepath.Join(elsewhere, "1.0.0", ".codex-plugin", "plugin.json"), `{"mcpServers":{"linked":{"command":"x"}}}`)
	if err := os.MkdirAll(filepath.Join(home, ".codex", "plugins", "cache", "local"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(elsewhere, filepath.Join(home, ".codex", "plugins", "cache", "local", "kit")); err != nil {
		t.Fatal(err)
	}
	if entries, err := ReadCodexPluginMCPServersUnderHome(home); err == nil || len(entries) != 0 {
		t.Fatalf("linked plugin folder: entries=%+v err=%v", entries, err)
	}
}

func TestReadMCPServersCodexIncludesPluginsAfterUserConfig(t *testing.T) {
	home := t.TempDir()
	writeRealCodexPluginLayout(t, home)
	writeCodexPluginTestFile(t, filepath.Join(home, ".codex", "config.toml"), realCodexPluginConfig+`
[mcp_servers.cua_repl]
command = "/usr/local/bin/user-cua"
`)
	userPath := filepath.Join(home, ".codex", "config.toml")
	entries, err := readMCPServersCodexAt(userPath, "")
	if err != nil {
		t.Fatal(err)
	}
	byName := codexEntriesByName(entries)
	if len(entries) != 3 || byName["sam-codex-smoke"].SourceScope != "user" || byName["codex_app"].SourceScope != "plugin" {
		t.Fatalf("entries = %+v", entries)
	}
	if cua := byName["cua_repl"]; cua.SourceScope != "user" || cua.Command != "/usr/local/bin/user-cua" {
		t.Fatalf("cua_repl = %+v, want the config.toml server to win the name", cua)
	}
	// The hook names the plugin server mcp__codex_app__<tool>.
	if entry, ok := LookupMCPServerUnderHome("codex", home, "", "codex_app"); !ok || entry.SourceScope != "plugin" {
		t.Fatalf("lookup codex_app = %+v, %t", entry, ok)
	}
	if entry, ok := LookupMCPServerUnderHome("codex", home, "", "sam_codex_smoke"); !ok || entry.Name != "sam-codex-smoke" {
		t.Fatalf("lookup sam_codex_smoke = %+v, %t", entry, ok)
	}

	// A plugin read failure leaves the lookups' list intact and no error,
	// while the snapshot read reports it.
	writeCodexPluginTestFile(t, filepath.Join(home, ".codex", "plugins", "cache", "openai-bundled", "codex-app-tools", "26.1123.101703", ".mcp.json"), `{`)
	entries, err = readMCPServersCodexAt(userPath, "")
	if err != nil || len(entries) != 2 {
		t.Fatalf("lookup read: entries=%+v err=%v", entries, err)
	}
	if _, _, pluginErr := readMCPServersCodexLayersWithPlugins(userPath, "", false); pluginErr == nil {
		t.Fatal("snapshot read did not report the plugin failure")
	}
}

func TestReadMCPServersForSnapshotCodexReportsPluginFailure(t *testing.T) {
	codexHome := filepath.Join(t.TempDir(), ".codex")
	t.Setenv("CODEX_HOME", codexHome)
	writeRealCodexPluginLayout(t, filepath.Dir(codexHome))
	writeCodexPluginTestFile(t, filepath.Join(codexHome, "config.toml"), realCodexPluginConfig)
	cfg := &Config{}
	entries, err, pluginErr := cfg.ReadMCPServersForSnapshot("codex")
	if err != nil || pluginErr != nil || len(codexEntriesByName(entries)) != 3 {
		t.Fatalf("entries=%+v err=%v pluginErr=%v", entries, err, pluginErr)
	}
	writeCodexPluginTestFile(t, filepath.Join(codexHome, "plugins", "cache", "openai-bundled", "unified-computer-use", "26.1123.101703", ".mcp.json"), `{`)
	if entries, err, pluginErr := cfg.ReadMCPServersForSnapshot("codex"); err != nil || pluginErr == nil || len(entries) != 2 {
		t.Fatalf("partial snapshot: entries=%+v err=%v pluginErr=%v", entries, err, pluginErr)
	}
	if entries, err := cfg.ReadMCPServersForConnector("codex"); err != nil || len(entries) != 2 {
		t.Fatalf("connector read: entries=%+v err=%v", entries, err)
	}
}

func TestMCPToolServerNameMatchesHookNames(t *testing.T) {
	for _, tc := range []struct{ connector, configured, hook string }{
		{"codex", "sam-codex-smoke", "sam_codex_smoke"},
		{"codex", "acme.notes", "acme_notes"},
		{"codex", "cua_repl", "cua_repl"},
		{"claudecode", "plugin:usm-kit:kit-time", "plugin_usm-kit_kit-time"},
		{"claudecode", "acme.notes", "acme_notes"},
		{"claudecode", "acme-notes", "acme-notes"},
		{"cursor", "sam-cursor-smoke", "sam-cursor-smoke"},
		{"cursor", "atlassian", "atlassian"},
	} {
		if got := MCPToolServerName(tc.connector, tc.configured); got != tc.hook {
			t.Errorf("MCPToolServerName(%q, %q) = %q, want %q", tc.connector, tc.configured, got, tc.hook)
		}
	}
}

// The managed Windows enumerator reads config.toml as the account and hands
// its content over: the plugins it enables are read from that Codex home,
// never from a config.toml found again on disk.
func TestReadCodexPluginMCPServersFromConfigUsesGivenContent(t *testing.T) {
	home := t.TempDir()
	writeRealCodexPluginLayout(t, home)
	writeCodexPluginTestFile(t, filepath.Join(home, ".codex", "config.toml"), "[plugins.\"codex-app-tools@openai-bundled\"]\nenabled = true\n")
	codexHome := filepath.Join(home, ".codex")

	entries, err := ReadCodexPluginMCPServersFromConfig(codexHome, []byte(realCodexPluginConfig), PluginFileAccess{})
	if err != nil {
		t.Fatal(err)
	}
	byName := codexEntriesByName(entries)
	if len(entries) != 2 || byName["cua_repl"].SourceScope != "plugin" || byName["cua_repl"].Disabled ||
		!byName["codex_app"].Disabled || byName["sam-codex-smoke"].Name != "" {
		t.Fatalf("plugin servers = %+v, want cua_repl and disabled codex_app from the given content", entries)
	}
	if _, err := ReadCodexPluginMCPServersFromConfig(".codex", []byte(realCodexPluginConfig), PluginFileAccess{}); err == nil {
		t.Fatal("a relative Codex home was read")
	}
}

// The managed Windows enumerator supplies its own link resolution and file
// read; every plugin file goes through them, read below its plugin root.
func TestPluginReadersUseGivenFileAccess(t *testing.T) {
	home := t.TempDir()
	writeRealCodexPluginLayout(t, home)
	codexHome := filepath.Join(home, ".codex")
	var reads []string
	resolved := 0
	files := PluginFileAccess{
		EvalLinks: func(path string) (string, error) {
			resolved++
			return filepath.Clean(path), nil
		},
		ReadFile: func(root, path string, limit int64) ([]byte, error) {
			rel, err := filepath.Rel(root, path)
			if err != nil || !filepath.IsLocal(rel) {
				t.Errorf("read %s outside root %s", path, root)
			}
			reads = append(reads, filepath.Base(path))
			return readMCPConfigFile(path, limit)
		},
	}
	entries, err := ReadCodexPluginMCPServersFromConfig(codexHome, []byte(realCodexPluginConfig), files)
	if err != nil || len(entries) != 2 {
		t.Fatalf("entries=%+v err=%v", entries, err)
	}
	if resolved == 0 || !slices.Contains(reads, "plugin.json") || !slices.Contains(reads, ".mcp.json") {
		t.Fatalf("resolved=%d reads=%v, want links resolved and the manifest and server files read through the given access", resolved, reads)
	}

	refused := PluginFileAccess{ReadFile: func(string, string, int64) ([]byte, error) { return nil, errors.New("refused") }}
	if entries, err := ReadCodexPluginMCPServersFromConfig(codexHome, []byte(realCodexPluginConfig), refused); err == nil || len(entries) != 0 {
		t.Fatalf("refused reads: entries=%+v err=%v", entries, err)
	}
	claudeDir := filepath.Join(t.TempDir(), ".claude")
	kit := writeClaudePluginInstall(t, claudeDir, "usm", "usm-kit", "1.0.0", map[string]string{
		".mcp.json": `{"mcpServers":{"kit-time":{"command":"time"}}}`,
	})
	writeClaudePluginRegistry(t, claudeDir, map[string]string{"usm-kit@usm": kit})
	if entries, err := ReadClaudePluginMCPServersUnderWith(claudeDir, refused); err == nil || len(entries) != 0 {
		t.Fatalf("Claude Code refused reads: entries=%+v err=%v", entries, err)
	}
	cursorHome := t.TempDir()
	writeCursorPluginVersion(t, cursorHome, "cursor-public", "kit", "v1", time.Now(),
		map[string]string{"mcp.json": `{"mcpServers":{"k":{"command":"k"}}}`})
	if entries, err := ReadCursorPluginMCPServersUnderHomeWith(cursorHome, refused); err == nil || len(entries) != 0 {
		t.Fatalf("Cursor refused reads: entries=%+v err=%v", entries, err)
	}
}
