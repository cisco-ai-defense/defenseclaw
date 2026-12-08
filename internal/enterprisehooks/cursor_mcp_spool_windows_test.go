// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build windows

package enterprisehooks

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/config"
)

// The enumerator publishes an account's ~/.cursor/mcp.json servers with the
// servers of its cached Cursor plugins, an mcp.json server winning a shared
// name. A missing mcp.json still publishes the plugin servers; an unreadable
// or malformed one publishes an unreadable record and no server. A plugin it
// cannot read keeps the servers it did read and adds the incomplete note,
// which goes once the plugin reads again; a note it cannot publish withdraws
// the record.
func TestWindowsCursorRecordIncludesPluginServers(t *testing.T) {
	alice := filepath.Join(t.TempDir(), "alice")
	const aliceSID = "S-1-5-21-1-1001"
	previousRead, previousPlugins, previousWrite := windowsCursorMCPRead, windowsCursorPluginServers, windowsMCPSpoolWrite
	t.Cleanup(func() {
		windowsCursorMCPRead, windowsCursorPluginServers, windowsMCPSpoolWrite = previousRead, previousPlugins, previousWrite
	})
	mcpBody := []byte(`{"mcpServers":{"notes":{"url":"http://127.0.0.1:1/mcp"},"sam-cursor-smoke":{"command":"python3"}}}`)
	var mcpErr error
	windowsCursorMCPRead = func(home string) ([]byte, error) {
		if !strings.EqualFold(home, alice) {
			t.Errorf("mcp.json read below %q", home)
		}
		return mcpBody, mcpErr
	}
	var pluginErr error
	windowsCursorPluginServers = func(home string) ([]config.MCPServerEntry, error) {
		if !strings.EqualFold(home, alice) {
			t.Errorf("plugins read below %q", home)
		}
		return []config.MCPServerEntry{
			{Name: "notes", Command: "plugin-notes", SourceScope: "plugin"},
			{Name: "local-test-echo", Command: "node", SourceScope: "plugin"},
		}, pluginErr
	}
	dir := filepath.Join(t.TempDir(), CursorMCPSpoolDirName)
	manifest := Manifest{Targets: []ManifestTarget{{SID: aliceSID, User: "alice", UserHome: alice, Connector: "cursor"}}}
	notePath := filepath.Join(dir, aliceSID+MCPSpoolIncompleteSuffix)
	write := func(stage string) {
		t.Helper()
		if err := WriteWindowsMCPSpool(dir, "cursor", manifest, nil, t.Logf); err != nil {
			t.Fatalf("%s: %v", stage, err)
		}
	}
	check := func(stage string, want map[string]string, wantNote bool) {
		t.Helper()
		servers, unreadable, err := ReadMCPSpool(dir, aliceSID, "cursor", nil)
		if err != nil || unreadable != nil {
			t.Fatalf("%s: %v %+v", stage, err, unreadable)
		}
		got := map[string]string{}
		for _, server := range servers {
			got[server.Name] = server.SourceScope
		}
		if len(got) != len(want) || len(servers) != len(want) {
			t.Fatalf("%s: published %+v, want %v", stage, servers, want)
		}
		for name, scope := range want {
			if got[name] != scope {
				t.Fatalf("%s: %s has scope %q, want %q (published %+v)", stage, name, got[name], scope, servers)
			}
		}
		for _, server := range servers {
			if server.Name == "notes" && want["notes"] == "user" && server.URL != "http://127.0.0.1:1/mcp" {
				t.Fatalf("%s: the plugin server displaced the mcp.json one: %+v", stage, server)
			}
		}
		note, err := ReadMCPSpoolIncomplete(dir, aliceSID, nil)
		if err != nil || (note != nil) != wantNote {
			t.Fatalf("%s: note %+v, %v; want note %v", stage, note, err, wantNote)
		}
	}
	all := map[string]string{"notes": "user", "sam-cursor-smoke": "user", "local-test-echo": "plugin"}

	write("complete")
	check("complete", all, false)

	pluginErr = errors.New("Cursor plugin folder is a link")
	write("plugin unreadable")
	check("plugin unreadable", all, true)

	pluginErr = nil
	write("plugin readable again")
	check("plugin readable again", all, false)

	mcpErr = os.ErrNotExist
	write("no mcp.json")
	check("no mcp.json", map[string]string{"notes": "plugin", "local-test-echo": "plugin"}, false)

	mcpErr, mcpBody = nil, []byte(`{"mcpServers":`)
	write("malformed mcp.json")
	if servers, unreadable, err := ReadMCPSpool(dir, aliceSID, "cursor", nil); err != nil || unreadable == nil || len(servers) != 0 {
		t.Fatalf("malformed mcp.json: servers %+v, unreadable %+v, %v", servers, unreadable, err)
	}

	mcpErr, mcpBody = errors.New("mcp.json is unreadable, changing, a link or larger than 1048576 bytes"), nil
	write("unreadable mcp.json")
	if servers, unreadable, err := ReadMCPSpool(dir, aliceSID, "cursor", nil); err != nil || unreadable == nil || len(servers) != 0 {
		t.Fatalf("unreadable mcp.json: servers %+v, unreadable %+v, %v", servers, unreadable, err)
	}

	mcpErr, mcpBody = nil, []byte(`{"mcpServers":{"notes":{"url":"http://127.0.0.1:1/mcp"},"sam-cursor-smoke":{"command":"python3"}}}`)
	pluginErr = errors.New("Cursor plugin folder is a link")
	windowsMCPSpoolWrite = func(dir, name, pattern string, data []byte, setOwnership func(string) error) error {
		if strings.HasSuffix(name, MCPSpoolIncompleteSuffix) {
			return errors.New("disk full")
		}
		return writeSpoolBytes(dir, name, pattern, data, setOwnership)
	}
	err := WriteWindowsMCPSpool(dir, "cursor", manifest, nil, t.Logf)
	if failures, _ := MCPSpoolRecordFailures(err); len(failures) != 1 {
		t.Fatalf("an unpublished note was not reported: %v", err)
	}
	if servers, _, readErr := ReadMCPSpool(dir, aliceSID, "cursor", nil); readErr == nil && len(servers) != 0 {
		t.Fatalf("a partial record stood without its note: %+v", servers)
	}
	if _, statErr := os.Stat(notePath); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("note after a failed publish: %v", statErr)
	}
}

// The Cursor reads themselves, on the file system: ~/.cursor/mcp.json and a
// completed plugin version of the profile cache, tagged with their source.
// A profile with neither publishes an empty record without a note, and a
// cache or an mcp.json reached through a reparse point is refused.
func TestWindowsCursorUserServersReadTheProfile(t *testing.T) {
	home := t.TempDir()
	version := filepath.Join(home, ".cursor", "plugins", "cache", "m", "tools", "1.0.0")
	for path, body := range map[string]string{
		filepath.Join(home, ".cursor", "mcp.json"): `{"mcpServers":{"sam-cursor-smoke":{"command":"python3"},"shared":{"command":"user"}}}`,
		filepath.Join(version, ".cache-complete"):  ``,
		filepath.Join(version, ".mcp.json"):        `{"mcpServers":{"local-test-echo":{"command":"${CURSOR_PLUGIN_ROOT}\\echo.exe"},"shared":{"command":"plugin"}}}`,
	} {
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	servers, unreadablePath, _, incomplete, err := windowsCursorUserServers("S-1-5-21-1-1001", home, t.Logf)
	if err != nil || incomplete != nil || unreadablePath != "" {
		t.Fatalf("read: %v, incomplete %v, unreadable %q", err, incomplete, unreadablePath)
	}
	byName := map[string]config.MCPServerEntry{}
	for _, server := range servers {
		byName[server.Name] = server
	}
	user, plugin, shared := byName["sam-cursor-smoke"], byName["local-test-echo"], byName["shared"]
	if len(servers) != 3 ||
		user.SourceScope != "user" || !strings.EqualFold(user.Source, filepath.Join(home, ".cursor", "mcp.json")) ||
		plugin.SourceScope != "plugin" || !strings.EqualFold(plugin.Command, filepath.Join(version, "echo.exe")) ||
		shared.Command != "user" || shared.SourceScope != "user" {
		t.Fatalf("servers = %+v", servers)
	}

	empty := t.TempDir()
	servers, unreadablePath, _, incomplete, err = windowsCursorUserServers("S-1-5-21-1-1002", empty, t.Logf)
	if err != nil || incomplete != nil || unreadablePath != "" || len(servers) != 0 {
		t.Fatalf("profile without Cursor: %+v, %v, incomplete %v, unreadable %q", servers, err, incomplete, unreadablePath)
	}

	linked := t.TempDir()
	if err := os.MkdirAll(filepath.Join(linked, ".cursor"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(home, ".cursor", "plugins"), filepath.Join(linked, ".cursor", "plugins")); err != nil {
		t.Skipf("cannot create a link: %v", err)
	}
	if servers, err := windowsCursorPluginServers(linked); err == nil {
		t.Fatalf("a plugin cache through a link was read: %+v", servers)
	}
	linkedLocal := t.TempDir()
	if err := os.MkdirAll(filepath.Join(linkedLocal, ".cursor", "plugins"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(home, ".cursor", "plugins", "cache"), filepath.Join(linkedLocal, ".cursor", "plugins", "local")); err != nil {
		t.Fatal(err)
	}
	if servers, err := windowsCursorPluginServers(linkedLocal); err == nil {
		t.Fatalf("a local plugin folder through a link was read: %+v", servers)
	}
	if err := os.Symlink(filepath.Join(home, ".cursor", "mcp.json"), filepath.Join(linked, ".cursor", "mcp.json")); err != nil {
		t.Fatal(err)
	}
	if _, path, _, _, err := windowsCursorUserServers("S-1-5-21-1-1003", linked, t.Logf); err == nil || path == "" {
		t.Fatalf("an mcp.json through a link was read: %v", err)
	}
}
