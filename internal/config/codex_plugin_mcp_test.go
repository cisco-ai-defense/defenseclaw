// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"os"
	"path/filepath"
	"runtime"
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

func TestReadCodexPluginMCPServersInlineManifestAndVersions(t *testing.T) {
	home := t.TempDir()
	writeCodexPluginTestFile(t, filepath.Join(home, ".codex", "config.toml"), "[plugins.\"kit@local\"]\nenabled = true\n")
	old := writeCodexPluginVersion(t, home, "local", "kit", "1.0.0", map[string]string{
		".codex-plugin/plugin.json": `{"mcpServers":{"old-server":{"command":"old"}}}`,
	})
	newer := writeCodexPluginVersion(t, home, "local", "kit", "2.0.0", map[string]string{
		".codex-plugin/plugin.json": `{"mcpServers":{"kit.notes":{"url":"https://kit.example/mcp"}}}`,
	})
	// A newer folder without a manifest is not a loadable version.
	writeCodexPluginTestFile(t, filepath.Join(home, ".codex", "plugins", "cache", "local", "kit", "3.0.0", "partial"), "")
	base := time.Now().Add(-time.Hour)
	for index, dir := range []string{old, newer, filepath.Join(home, ".codex", "plugins", "cache", "local", "kit", "3.0.0")} {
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
		t.Fatalf("entries = %+v, want the newest manifest version's inline server", entries)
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
	entries, err := cfg.ReadMCPServersForSnapshot("codex")
	if err != nil || len(codexEntriesByName(entries)) != 3 {
		t.Fatalf("entries=%+v err=%v", entries, err)
	}
	writeCodexPluginTestFile(t, filepath.Join(codexHome, "plugins", "cache", "openai-bundled", "unified-computer-use", "26.1123.101703", ".mcp.json"), `{`)
	if entries, err := cfg.ReadMCPServersForSnapshot("codex"); err == nil || len(entries) != 2 {
		t.Fatalf("partial snapshot: entries=%+v err=%v", entries, err)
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

	entries, err := ReadCodexPluginMCPServersFromConfig(codexHome, []byte(realCodexPluginConfig))
	if err != nil {
		t.Fatal(err)
	}
	byName := codexEntriesByName(entries)
	if len(entries) != 2 || byName["cua_repl"].SourceScope != "plugin" || byName["cua_repl"].Disabled ||
		!byName["codex_app"].Disabled || byName["sam-codex-smoke"].Name != "" {
		t.Fatalf("plugin servers = %+v, want cua_repl and disabled codex_app from the given content", entries)
	}
	if _, err := ReadCodexPluginMCPServersFromConfig(".codex", []byte(realCodexPluginConfig)); err == nil {
		t.Fatal("a relative Codex home was read")
	}
}
