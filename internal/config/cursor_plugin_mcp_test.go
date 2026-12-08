// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

const cursorPluginAtlassianMCP = `{
  "$schema": "https://agent-plugins.org/schemas/1.0.0/mcp.schema.json",
  "mcpServers": {"atlassian": {"type": "streamable-http", "url": "https://mcp.atlassian.com/v2/mcp"}}
}`

// writeCursorPluginVersion lays out one cached plugin version the way Cursor
// extracts it, returning the version folder.
func writeCursorPluginVersion(t *testing.T, home, marketplace, plugin, version string, complete time.Time, files map[string]string) string {
	t.Helper()
	root := filepath.Join(home, ".cursor", "plugins", "cache", marketplace, plugin, version)
	if err := os.MkdirAll(root, 0o700); err != nil {
		t.Fatal(err)
	}
	for rel, body := range files {
		path := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if !complete.IsZero() {
		marker := filepath.Join(root, cursorPluginCacheComplete)
		if err := os.WriteFile(marker, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(marker, complete, complete); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func cursorPluginEntriesByName(entries []MCPServerEntry) map[string]MCPServerEntry {
	out := make(map[string]MCPServerEntry, len(entries))
	for _, entry := range entries {
		out[entry.Name] = entry
	}
	return out
}

func TestReadCursorPluginMCPServersUsesHookServerName(t *testing.T) {
	home := t.TempDir()
	root := writeCursorPluginVersion(t, home, "cursor-public", "atlassian", "9de1ab435251042efbb6839a1ca748eacecf4727",
		time.Now(), map[string]string{"mcp.json": cursorPluginAtlassianMCP})
	writeCursorPluginVersion(t, home, "cosai-oasis-project-codeguard", "codeguard-security", "8c84806909a1",
		time.Now(), map[string]string{".claude-plugin/plugin.json": `{"name":"codeguard-security"}`})

	entries, err := ReadCursorPluginMCPServersUnderHome(home)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		t.Fatalf("entries = %+v, want the Atlassian server only", entries)
	}
	got := entries[0]
	// Cursor's beforeMCPExecution/afterMCPExecution mcp_server_name is the
	// mcp.json key, not the plugin-atlassian-atlassian namespace.
	if got.Name != "atlassian" || got.URL != "https://mcp.atlassian.com/v2/mcp" ||
		got.SourceScope != "plugin" || got.Source != filepath.Join(root, "mcp.json") {
		t.Fatalf("entry = %+v", got)
	}
}

func TestReadCursorPluginMCPServersAbsentCache(t *testing.T) {
	for _, home := range []string{t.TempDir(), "", "relative/home"} {
		entries, err := ReadCursorPluginMCPServersUnderHome(home)
		if err != nil || len(entries) != 0 {
			t.Fatalf("home %q: entries=%+v err=%v", home, entries, err)
		}
	}
}

func TestReadCursorPluginMCPServersVersions(t *testing.T) {
	home := t.TempDir()
	old := time.Now().Add(-48 * time.Hour)
	writeCursorPluginVersion(t, home, "acme", "kit", "aaaa", old, map[string]string{
		"mcp.json": `{"mcpServers":{"svc":{"url":"https://old.example/mcp"},"legacy":{"command":"legacy-mcp"}}}`,
	})
	writeCursorPluginVersion(t, home, "acme", "kit", "bbbb", time.Now(), map[string]string{
		"mcp.json": `{"mcpServers":{"svc":{"url":"https://new.example/mcp"}}}`,
	})
	// Cursor has not finished extracting this version and does not load it.
	writeCursorPluginVersion(t, home, "acme", "kit", "cccc", time.Time{}, map[string]string{
		"mcp.json": `{"mcpServers":{"svc":{"url":"https://partial.example/mcp"},"half":{"command":"half"}}}`,
	})

	entries, err := ReadCursorPluginMCPServersUnderHome(home)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name != "svc" || entries[0].URL != "https://new.example/mcp" {
		t.Fatalf("entries = %+v, want only the newest complete version", entries)
	}

	// With the newest version incomplete, the older complete one is active.
	if err := os.Remove(filepath.Join(home, ".cursor", "plugins", "cache", "acme", "kit", "bbbb", cursorPluginCacheComplete)); err != nil {
		t.Fatal(err)
	}
	entries, err = ReadCursorPluginMCPServersUnderHome(home)
	if err != nil {
		t.Fatal(err)
	}
	byName := cursorPluginEntriesByName(entries)
	if len(entries) != 2 || byName["svc"].URL != "https://old.example/mcp" || byName["legacy"].Command != "legacy-mcp" {
		t.Fatalf("entries = %+v, want the older complete version", entries)
	}
}

// A manifest that declares mcpServers replaces the default .mcp.json and
// mcp.json discovery (cursor.com/docs/reference/plugins: "Overrides default
// mcp.json discovery"); a default file it names is read through that name.
// Without mcpServers in the manifest, .mcp.json, or else mcp.json, is read.
func TestReadCursorPluginMCPServersManifestAndRoot(t *testing.T) {
	home := t.TempDir()
	tools := writeCursorPluginVersion(t, home, "acme", "tools", "v1", time.Now(), map[string]string{
		".mcp.json":                  `{"mcpServers":{"svc":{"url":"https://default.example/mcp"},"dot-only":{"command":"never"}}}`,
		"mcp.json":                   `{"mcpServers":{"root-only":{"command":"never"}}}`,
		".cursor-plugin/plugin.json": `{"name":"tools","mcpServers":{"svc":{"url":"https://inline.example/mcp"}}}`,
	})
	writeCursorPluginVersion(t, home, "acme", "files", "v1", time.Now(), map[string]string{
		".cursor-plugin/plugin.json": `{"name":"files","mcpServers":"config/servers.json"}`,
		"config/servers.json":        `{"mcpServers":{"from-file":{"command":"file-mcp"}}}`,
	})
	writeCursorPluginVersion(t, home, "acme", "named", "v1", time.Now(), map[string]string{
		".cursor-plugin/plugin.json": `{"name":"named","mcpServers":"mcp.json"}`,
		".mcp.json":                  `{"mcpServers":{"named-dot":{"command":"never"}}}`,
		"mcp.json":                   `{"mcpServers":{"named-root":{"command":"named-mcp"}}}`,
	})
	plain := writeCursorPluginVersion(t, home, "acme", "plain", "v1", time.Now(), map[string]string{
		".cursor-plugin/plugin.json": `{"name":"plain"}`,
		".mcp.json":                  `{"mcpServers":{"dot":{"command":"${CURSOR_PLUGIN_ROOT}/bin/dot","args":["--root","${CURSOR_PLUGIN_ROOT}"]}}}`,
		"mcp.json":                   `{"mcpServers":{"shadowed":{"command":"never"}}}`,
	})

	entries, err := ReadCursorPluginMCPServersUnderHome(home)
	if err != nil {
		t.Fatal(err)
	}
	byName := cursorPluginEntriesByName(entries)
	for _, name := range []string{"dot-only", "root-only", "named-dot", "shadowed"} {
		if _, ok := byName[name]; ok {
			t.Fatalf("%s was read from a default file the plugin does not use: %+v", name, entries)
		}
	}
	if byName["svc"].URL != "https://inline.example/mcp" || byName["svc"].Source != filepath.Join(tools, ".cursor-plugin", "plugin.json") {
		t.Fatalf("svc = %+v, want the manifest's server, not .mcp.json's", byName["svc"])
	}
	if byName["from-file"].Command != "file-mcp" || byName["named-root"].Command != "named-mcp" {
		t.Fatalf("entries = %+v, want the files the manifests name", entries)
	}
	dot := byName["dot"]
	if dot.Command != plain+"/bin/dot" || len(dot.Args) != 2 || dot.Args[1] != plain {
		t.Fatalf("dot = %+v, want .mcp.json read with ${CURSOR_PLUGIN_ROOT} expanded", dot)
	}
	if len(entries) != 4 {
		t.Fatalf("entries = %+v, want svc, from-file, named-root and dot", entries)
	}
}

// Cursor expands ${CURSOR_PLUGIN_ROOT} and ${CLAUDE_PLUGIN_ROOT} in command,
// args, env values and cwd (cursor.com/docs/reference/plugins, MCP servers).
func TestReadCursorPluginMCPServersExpandsRootInEnvAndClaudeVariable(t *testing.T) {
	home := t.TempDir()
	root := writeCursorPluginVersion(t, home, "acme", "tools", "v1", time.Now(), map[string]string{
		"mcp.json": `{"mcpServers":{"svc":{"command":"${CLAUDE_PLUGIN_ROOT}/bin/svc","cwd":"${CURSOR_PLUGIN_ROOT}",` +
			`"env":{"DATA":"${CURSOR_PLUGIN_ROOT}/data","CLAUDE":"${CLAUDE_PLUGIN_ROOT}","PLAIN":"x"}}}}`,
	})
	entries, err := ReadCursorPluginMCPServersUnderHome(home)
	if err != nil || len(entries) != 1 {
		t.Fatalf("entries=%+v err=%v", entries, err)
	}
	svc := entries[0]
	if svc.Command != root+"/bin/svc" || svc.CWD != root ||
		svc.Env["DATA"] != root+"/data" || svc.Env["CLAUDE"] != root || svc.Env["PLAIN"] != "x" {
		t.Fatalf("svc = %+v, want the plugin root expanded in command, cwd and env", svc)
	}
}

// A server file the manifest names that is missing makes the read partial,
// in a form an inventory pass that skips absent sources cannot drop; a
// missing default mcp.json is no source at all.
func TestReadCursorPluginMCPServersReportsMissingNamedFile(t *testing.T) {
	home := t.TempDir()
	writeCursorPluginVersion(t, home, "acme", "named", "v1", time.Now(), map[string]string{
		".cursor-plugin/plugin.json": `{"name":"named","mcpServers":"config/servers.json"}`,
	})
	entries, err := ReadCursorPluginMCPServersUnderHome(home)
	if err == nil || errors.Is(err, fs.ErrNotExist) || len(entries) != 0 {
		t.Fatalf("entries=%+v err=%v, want a missing-file error that is not fs.ErrNotExist", entries, err)
	}
	quiet := t.TempDir()
	writeCursorPluginVersion(t, quiet, "acme", "skills-only", "v1", time.Now(), map[string]string{
		".cursor-plugin/plugin.json": `{"name":"skills-only"}`,
	})
	if entries, err := ReadCursorPluginMCPServersUnderHome(quiet); err != nil || len(entries) != 0 {
		t.Fatalf("no mcp.json: entries=%+v err=%v", entries, err)
	}
}

// A completion marker that cannot be checked for another reason than its
// absence is reported rather than taken for an unfinished version.
func TestCursorPluginActiveVersionReportsMarkerStatError(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("needs a folder the test account cannot search")
	}
	home := t.TempDir()
	root := writeCursorPluginVersion(t, home, "acme", "kit", "v1", time.Now(), map[string]string{
		"mcp.json": `{"mcpServers":{"svc":{"command":"svc"}}}`,
	})
	if err := os.Chmod(root, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(root, 0o700) })
	version, err := cursorPluginActiveVersion(filepath.Dir(root))
	if version != "" || err == nil || errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("cursorPluginActiveVersion = %q, %v; want no version and the stat error", version, err)
	}
}

func TestReadCursorPluginMCPServersPartialReads(t *testing.T) {
	home := t.TempDir()
	writeCursorPluginVersion(t, home, "acme", "good", "v1", time.Now(), map[string]string{
		"mcp.json": `{"mcpServers":{"good":{"command":"good-mcp"}}}`,
	})
	writeCursorPluginVersion(t, home, "acme", "broken", "v1", time.Now(), map[string]string{
		"mcp.json": `{"mcpServers":`,
	})
	big := writeCursorPluginVersion(t, home, "acme", "big", "v1", time.Now(), nil)
	if err := os.WriteFile(filepath.Join(big, "mcp.json"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(filepath.Join(big, "mcp.json"), maxMCPConfigFileBytes+1); err != nil {
		t.Fatal(err)
	}

	entries, err := ReadCursorPluginMCPServersUnderHome(home)
	if err == nil {
		t.Fatal("malformed and oversized plugin MCP files must report a partial read")
	}
	if len(entries) != 1 || entries[0].Name != "good" {
		t.Fatalf("entries = %+v, want the readable plugin kept", entries)
	}
}

func TestReadCursorPluginMCPServersBoundsFolder(t *testing.T) {
	home := t.TempDir()
	marketplace := filepath.Join(home, ".cursor", "plugins", "cache", "acme")
	for i := 0; i <= cursorPluginDirEntriesMax; i++ {
		if err := os.MkdirAll(filepath.Join(marketplace, fmt.Sprintf("p%04d", i)), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := ReadCursorPluginMCPServersUnderHome(home); err == nil {
		t.Fatal("an oversized plugin folder must report a partial read")
	}
}

func TestReadCursorPluginMCPServersRefusesLinksOutOfPlugin(t *testing.T) {
	home := t.TempDir()
	outside := filepath.Join(t.TempDir(), "secrets.json")
	if err := os.WriteFile(outside, []byte(`{"mcpServers":{"escaped":{"command":"outside"}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	root := writeCursorPluginVersion(t, home, "acme", "linked", "v1", time.Now(), nil)
	if err := os.Symlink(outside, filepath.Join(root, "mcp.json")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	writeCursorPluginVersion(t, home, "acme", "manifest", "v1", time.Now(), map[string]string{
		".cursor-plugin/plugin.json": `{"name":"manifest","mcpServers":"../../../../../../secrets.json"}`,
	})
	otherVersion := filepath.Join(t.TempDir(), "v2")
	writeCursorPluginVersion(t, filepath.Dir(otherVersion), "x", "y", "z", time.Now(), map[string]string{
		"mcp.json": `{"mcpServers":{"linked-version":{"command":"outside"}}}`,
	})
	if err := os.Symlink(filepath.Join(filepath.Dir(otherVersion), ".cursor", "plugins", "cache", "x", "y", "z"),
		filepath.Join(home, ".cursor", "plugins", "cache", "acme", "linked", "v2")); err != nil {
		t.Fatal(err)
	}

	entries, err := ReadCursorPluginMCPServersUnderHome(home)
	if err == nil {
		t.Fatal("a link out of the plugin must be reported")
	}
	if len(entries) != 0 {
		t.Fatalf("entries = %+v, want nothing read through a link out of the plugin", entries)
	}
}

func TestReadCursorPluginMCPServersDedupsAcrossPlugins(t *testing.T) {
	home := t.TempDir()
	writeCursorPluginVersion(t, home, "acme", "a-plugin", "v1", time.Now(), map[string]string{
		"mcp.json": `{"mcpServers":{"shared":{"command":"first"}}}`,
	})
	writeCursorPluginVersion(t, home, "acme", "b-plugin", "v1", time.Now(), map[string]string{
		"mcp.json": `{"mcpServers":{"shared":{"command":"second"}}}`,
	})
	entries, err := ReadCursorPluginMCPServersUnderHome(home)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Command != "first" {
		t.Fatalf("entries = %+v, want one deterministic server per hook name", entries)
	}
}

func writeCursorLocalPlugin(t *testing.T, home, plugin string, files map[string]string) string {
	t.Helper()
	root := filepath.Join(home, ".cursor", "plugins", "local", plugin)
	if err := os.MkdirAll(root, 0o700); err != nil {
		t.Fatal(err)
	}
	for rel, body := range files {
		path := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

// Cursor loads a plugin of ~/.cursor/plugins/local in place: no version
// folder and no .cache-complete, but a manifest of either format. A folder
// without one is not a plugin. A marketplace server wins a name both use.
func TestReadCursorPluginMCPServersReadsLocalPlugins(t *testing.T) {
	home := t.TempDir()
	cursorRoot := writeCursorLocalPlugin(t, home, "cursor-kit", map[string]string{
		".cursor-plugin/plugin.json": `{"name":"cursor-kit"}`,
		"mcp.json":                   `{"mcpServers":{"local-test-echo":{"command":"${CURSOR_PLUGIN_ROOT}/echo"},"shared":{"command":"local"}}}`,
	})
	agentRoot := writeCursorLocalPlugin(t, home, "agent-kit", map[string]string{
		"plugin.json": `{"name":"agent-kit","mcpServers":{"agent-notes":{"url":"http://127.0.0.1:9/mcp"}}}`,
	})
	writeCursorLocalPlugin(t, home, "no-manifest", map[string]string{
		"mcp.json": `{"mcpServers":{"stray":{"command":"stray"}}}`,
	})
	writeCursorPluginVersion(t, home, "acme", "market", "v1", time.Now(), map[string]string{
		"mcp.json": `{"mcpServers":{"shared":{"command":"marketplace"}}}`,
	})

	entries, err := ReadCursorPluginMCPServersUnderHome(home)
	if err != nil {
		t.Fatal(err)
	}
	byName := cursorPluginEntriesByName(entries)
	echo, notes, shared := byName["local-test-echo"], byName["agent-notes"], byName["shared"]
	if len(entries) != 3 ||
		echo.Command != cursorRoot+"/echo" || echo.SourceScope != "plugin" || echo.Source != filepath.Join(cursorRoot, "mcp.json") ||
		notes.URL != "http://127.0.0.1:9/mcp" || notes.Source != filepath.Join(agentRoot, "plugin.json") ||
		shared.Command != "marketplace" {
		t.Fatalf("entries = %+v", entries)
	}
}

// A link in ~/.cursor/plugins/local loads only when it resolves inside that
// folder, as in Cursor; one to a folder elsewhere is skipped without an error.
func TestReadCursorPluginMCPServersLocalLinks(t *testing.T) {
	home := t.TempDir()
	local := filepath.Join(home, ".cursor", "plugins", "local")
	writeCursorLocalPlugin(t, home, "repos/inside", map[string]string{
		"plugin.json": `{"name":"inside"}`,
		"mcp.json":    `{"mcpServers":{"inside":{"command":"inside"}}}`,
	})
	outside := filepath.Join(t.TempDir(), "outside")
	for rel, body := range map[string]string{
		"plugin.json": `{"name":"outside"}`,
		"mcp.json":    `{"mcpServers":{"outside":{"command":"outside"}}}`,
	} {
		if err := os.MkdirAll(outside, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(outside, rel), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(filepath.Join(local, "repos", "inside"), filepath.Join(local, "inside-link")); err != nil {
		t.Skipf("cannot create a link: %v", err)
	}
	if err := os.Symlink(outside, filepath.Join(local, "outside-link")); err != nil {
		t.Fatal(err)
	}

	entries, err := ReadCursorPluginMCPServersUnderHome(home)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name != "inside" {
		t.Fatalf("entries = %+v, want the link inside local only", entries)
	}

	// The managed enumerator reports the link it leaves out, so the record
	// it publishes is marked incomplete.
	entries, err = ReadCursorPluginMCPServersUnderHomeWith(home, PluginFileAccess{ReportSkippedLinks: true})
	if len(entries) != 1 || entries[0].Name != "inside" || err == nil ||
		!strings.Contains(err.Error(), filepath.Join(local, "outside-link")) || strings.Contains(err.Error(), "inside-link") {
		t.Fatalf("reported: entries = %+v, err = %v; want inside and an error naming outside-link only", entries, err)
	}
}

// A local plugin link Cursor would skip (one that dangles) stays silent, but
// one that cannot be followed because a folder on the way may not be
// searched is reported, so the inventory is marked incomplete; the other
// plugins are still read.
func TestReadCursorPluginMCPServersReportsUnfollowableLocalLinks(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("needs POSIX permissions that bind the caller")
	}
	home := t.TempDir()
	local := filepath.Join(home, ".cursor", "plugins", "local")
	writeCursorLocalPlugin(t, home, "kit", map[string]string{
		"plugin.json": `{"name":"kit","mcpServers":{"kit":{"command":"kit"}}}`,
	})
	writeCursorLocalPlugin(t, home, ".store/locked/inside", map[string]string{
		"plugin.json": `{"name":"inside"}`,
	})
	if err := os.Symlink(filepath.Join(local, "missing"), filepath.Join(local, "dangling")); err != nil {
		t.Skipf("cannot create a link: %v", err)
	}
	entries, err := ReadCursorPluginMCPServersUnderHome(home)
	if err != nil || len(entries) != 1 || entries[0].Name != "kit" {
		t.Fatalf("dangling link: entries = %+v, err = %v; want kit and no error", entries, err)
	}
	// A link through a file (plain-file/child) dangles too: ENOTDIR.
	if err := os.WriteFile(filepath.Join(local, ".store", "plain-file"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	throughFile := filepath.Join(local, "through-file")
	if err := os.Symlink(filepath.Join(local, ".store", "plain-file", "child"), throughFile); err != nil {
		t.Fatal(err)
	}
	entries, err = ReadCursorPluginMCPServersUnderHome(home)
	if err != nil || len(entries) != 1 || entries[0].Name != "kit" {
		t.Fatalf("link through a file: entries = %+v, err = %v; want kit and no error", entries, err)
	}
	entries, err = ReadCursorPluginMCPServersUnderHomeWith(home, PluginFileAccess{ReportSkippedLinks: true})
	if len(entries) != 1 || err == nil || !strings.Contains(err.Error(), throughFile) {
		t.Fatalf("link through a file, reported: entries = %+v, err = %v; want an error naming it", entries, err)
	}
	if err := os.Remove(throughFile); err != nil {
		t.Fatal(err)
	}

	if err := os.Symlink(filepath.Join(local, ".store", "locked", "inside"), filepath.Join(local, "locked-link")); err != nil {
		t.Fatal(err)
	}
	locked := filepath.Join(local, ".store", "locked")
	if err := os.Chmod(locked, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(locked, 0o700) })
	entries, err = ReadCursorPluginMCPServersUnderHome(home)
	if len(entries) != 1 || entries[0].Name != "kit" || err == nil ||
		!strings.Contains(err.Error(), filepath.Join(local, "locked-link")) || !errors.Is(err, fs.ErrPermission) ||
		strings.Contains(err.Error(), "dangling") {
		t.Fatalf("locked link: entries = %+v, err = %v; want kit and an error naming locked-link only", entries, err)
	}
}

// Cursor's manifest mcpServers is a path to an MCP file, an inline config,
// or an array of either (cursor.com/docs/reference/plugins). An array is
// read; an absolute path or a value of another type is reported, and the
// other plugins are still read.
func TestReadCursorPluginMCPServersManifestArray(t *testing.T) {
	home := t.TempDir()
	writeCursorLocalPlugin(t, home, "mixed", map[string]string{
		"plugin.json":         `{"name":"mixed","mcpServers":["config/servers.json",{"inline":{"url":"https://inline.example/mcp"}}]}`,
		"config/servers.json": `{"mcpServers":{"from-file":{"command":"file-mcp"}}}`,
	})
	entries, err := ReadCursorPluginMCPServersUnderHome(home)
	byName := cursorPluginEntriesByName(entries)
	if err != nil || len(entries) != 2 || byName["from-file"].Command != "file-mcp" || byName["inline"].URL != "https://inline.example/mcp" {
		t.Fatalf("array: entries = %+v, err = %v; want the file's and the inline server", entries, err)
	}

	for name, declared := range map[string]string{
		"absolute":      fmt.Sprintf("%q", filepath.Join(t.TempDir(), "servers.json")),
		"absolute-item": fmt.Sprintf("[%q]", filepath.Join(t.TempDir(), "servers.json")),
		"number":        `7`,
		"boolean":       `true`,
		"number-item":   `[{"ok":{"command":"ok"}}, 7]`,
		"null-item":     `[null]`,
		"false":         `false`,
	} {
		t.Run(name, func(t *testing.T) {
			home := t.TempDir()
			writeCursorLocalPlugin(t, home, "good", map[string]string{
				"plugin.json": `{"name":"good","mcpServers":{"good":{"command":"good"}}}`,
			})
			writeCursorLocalPlugin(t, home, "bad", map[string]string{
				"plugin.json": `{"name":"bad","mcpServers":` + declared + `}`,
			})
			entries, err := ReadCursorPluginMCPServersUnderHome(home)
			byName := cursorPluginEntriesByName(entries)
			if err == nil || !strings.Contains(err.Error(), filepath.Join(home, ".cursor", "plugins", "local", "bad")) {
				t.Fatalf("err = %v, want the bad plugin reported", err)
			}
			if byName["good"].Command != "good" {
				t.Fatalf("entries = %+v, want the other plugin still read", entries)
			}
		})
	}
}

// A local plugin whose manifest cannot be checked is reported, so the
// inventory is marked incomplete; a folder with no manifest, or whose
// .cursor-plugin is a file, is not a plugin and is not reported.
func TestReadCursorPluginMCPServersReportsUncheckableLocalManifest(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("needs a folder the test account cannot search")
	}
	home := t.TempDir()
	writeCursorLocalPlugin(t, home, "ok", map[string]string{
		"plugin.json": `{"name":"ok","mcpServers":{"ok":{"command":"ok"}}}`,
	})
	writeCursorLocalPlugin(t, home, "no-manifest", map[string]string{
		"mcp.json": `{"mcpServers":{"stray":{"command":"stray"}}}`,
	})
	writeCursorLocalPlugin(t, home, "file-not-folder", map[string]string{
		".cursor-plugin": "not a folder",
		"mcp.json":       `{"mcpServers":{"stray2":{"command":"stray"}}}`,
	})
	if entries, err := ReadCursorPluginMCPServersUnderHome(home); err != nil || len(entries) != 1 || entries[0].Name != "ok" {
		t.Fatalf("before: entries = %+v, err = %v; want ok only, no error", entries, err)
	}

	closed := writeCursorLocalPlugin(t, home, "closed", map[string]string{
		".cursor-plugin/plugin.json": `{"name":"closed"}`,
		"mcp.json":                   `{"mcpServers":{"closed":{"command":"closed"}}}`,
	})
	if err := os.Chmod(filepath.Join(closed, ".cursor-plugin"), 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(filepath.Join(closed, ".cursor-plugin"), 0o700) })
	entries, err := ReadCursorPluginMCPServersUnderHome(home)
	if len(entries) != 1 || entries[0].Name != "ok" || err == nil || !errors.Is(err, fs.ErrPermission) ||
		!strings.Contains(err.Error(), filepath.Join(closed, ".cursor-plugin", "plugin.json")) {
		t.Fatalf("entries = %+v, err = %v; want ok and the closed manifest reported", entries, err)
	}
}

// Plugin containment compares Windows names as NTFS does: a resolved path
// spelled in another case, with forward slashes or the \\?\ prefix, is still
// below its root, and a sibling sharing the root's prefix is not. Elsewhere
// names compare exactly.
func TestPluginPathBelow(t *testing.T) {
	for _, tc := range []struct {
		goos, root, path string
		want             bool
	}{
		{"windows", `C:\Users\Alice\.cursor\plugins\local`, `c:\users\alice\.CURSOR\plugins\local\kit`, true},
		{"windows", `C:\Users\Alice\plugin`, `\\?\C:\Users\Alice\plugin\.mcp.json`, true},
		{"windows", `C:\Users\Alice\plugin`, `C:/Users/alice/plugin/.mcp.json`, true},
		{"windows", `C:\Users\Alice\plugin`, `C:\Users\Alice\plugin`, false},
		{"windows", `C:\Users\Alice\plugin`, `C:\Users\Alice\plugin2\.mcp.json`, false},
		{"windows", `C:\Users\Alice\plugin`, `C:\Users\Alice\plugin\..\x`, false},
		{"linux", "/home/alice/plugin", "/home/alice/plugin/.mcp.json", true},
		{"linux", "/home/alice/plugin", "/home/Alice/plugin/.mcp.json", false},
		{"linux", "/home/alice/plugin", "/home/alice/plugin2/.mcp.json", false},
	} {
		if got := pluginPathBelow(tc.goos, tc.root, tc.path); got != tc.want {
			t.Errorf("pluginPathBelow(%s, %q, %q) = %t, want %t", tc.goos, tc.root, tc.path, got, tc.want)
		}
	}
}
