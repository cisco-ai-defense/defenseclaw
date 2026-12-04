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
	"golang.org/x/sys/windows"
)

// The enumerator publishes, with an account's config.toml servers, the
// servers of the Codex plugins that file enables, read from the same Codex
// home (CODEX_HOME when set). A config.toml server wins a shared name. A
// plugin it cannot read keeps the servers it did read in the record and adds
// the incomplete note, which goes once the plugin reads again; a note it
// cannot publish withdraws the record.
func TestWindowsCodexRecordIncludesPluginServers(t *testing.T) {
	root := t.TempDir()
	alice := filepath.Join(root, "alice")
	relocated := filepath.Join(root, "codex-home-alice")
	const aliceSID = "S-1-5-21-1-1001"
	configBody := "[plugins.\"tools@m\"]\nenabled = true\n[mcp_servers.notes]\nurl = \"http://127.0.0.1:1/mcp\"\n"
	previousRead, previousEnvironment, previousPlugins, previousWrite :=
		windowsCodexConfigRead, windowsUserEnvironment, windowsCodexPluginServers, windowsMCPSpoolWrite
	t.Cleanup(func() {
		windowsCodexConfigRead, windowsUserEnvironment, windowsCodexPluginServers, windowsMCPSpoolWrite =
			previousRead, previousEnvironment, previousPlugins, previousWrite
	})
	windowsCodexConfigRead = func(path string, _ *windows.SID, _ string) ([]byte, error) {
		if strings.EqualFold(filepath.Clean(path), filepath.Join(relocated, "config.toml")) {
			return []byte(configBody), nil
		}
		return nil, os.ErrNotExist
	}
	windowsUserEnvironment = func(sid, name string) string {
		if strings.EqualFold(sid, aliceSID) && name == "CODEX_HOME" {
			return relocated
		}
		return ""
	}
	var pluginErr error
	var pluginHome string
	windowsCodexPluginServers = func(codexHome, home string, data []byte) ([]config.MCPServerEntry, error) {
		pluginHome = codexHome
		if string(data) != configBody || !strings.EqualFold(home, alice) {
			t.Errorf("plugins read from %q with %q", home, data)
		}
		return []config.MCPServerEntry{
			{Name: "notes", Command: "plugin-notes", SourceScope: "plugin"},
			{Name: "cua_repl", Command: "node_repl", SourceScope: "plugin"},
			{Name: "codex_app", Command: "launch", SourceScope: "plugin", Disabled: true},
		}, pluginErr
	}
	dir := filepath.Join(t.TempDir(), CodexMCPSpoolDirName)
	manifest := Manifest{Targets: []ManifestTarget{{SID: aliceSID, User: "alice", UserHome: alice, Connector: "codex"}}}
	notePath := filepath.Join(dir, aliceSID+MCPSpoolIncompleteSuffix)
	check := func(stage string, wantNote bool) {
		t.Helper()
		servers, unreadable, err := ReadMCPSpool(dir, aliceSID, "codex", nil)
		if err != nil || unreadable != nil {
			t.Fatalf("%s: %v %+v", stage, err, unreadable)
		}
		byName := map[string]config.MCPServerEntry{}
		for _, server := range servers {
			byName[server.Name] = server
		}
		if len(servers) != 3 || byName["notes"].SourceScope != "user" || byName["cua_repl"].SourceScope != "plugin" ||
			!byName["codex_app"].Disabled {
			t.Fatalf("%s: published %+v", stage, servers)
		}
		note, err := ReadMCPSpoolIncomplete(dir, aliceSID, nil)
		if err != nil || (note != nil) != wantNote {
			t.Fatalf("%s: note %+v, %v; want note %v", stage, note, err, wantNote)
		}
	}

	if err := WriteWindowsMCPSpool(dir, "codex", manifest, nil, t.Logf); err != nil {
		t.Fatal(err)
	}
	if !strings.EqualFold(pluginHome, relocated) {
		t.Fatalf("plugins read below %q, want the CODEX_HOME Codex reads", pluginHome)
	}
	check("complete", false)

	pluginErr = errors.New("Codex plugin folder is a link")
	if err := WriteWindowsMCPSpool(dir, "codex", manifest, nil, t.Logf); err != nil {
		t.Fatal(err)
	}
	check("plugin unreadable", true)

	pluginErr = nil
	if err := WriteWindowsMCPSpool(dir, "codex", manifest, nil, t.Logf); err != nil {
		t.Fatal(err)
	}
	check("plugin readable again", false)

	pluginErr = errors.New("Codex plugin folder is a link")
	windowsMCPSpoolWrite = func(dir, name, pattern string, data []byte, setOwnership func(string) error) error {
		if strings.HasSuffix(name, MCPSpoolIncompleteSuffix) {
			return errors.New("disk full")
		}
		return writeSpoolBytes(dir, name, pattern, data, setOwnership)
	}
	err := WriteWindowsMCPSpool(dir, "codex", manifest, nil, t.Logf)
	if failures, _ := MCPSpoolRecordFailures(err); len(failures) != 1 {
		t.Fatalf("an unpublished note was not reported: %v", err)
	}
	if servers, _, readErr := ReadMCPSpool(dir, aliceSID, "codex", nil); readErr == nil && len(servers) != 0 {
		t.Fatalf("a partial record stood without its note: %+v", servers)
	}
	if _, statErr := os.Stat(notePath); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("note after a failed publish: %v", statErr)
	}
}

// The plugin read itself, on the file system: it reads the enabled plugin of
// the Codex home inside the profile and refuses a cache reached through a
// reparse point.
func TestWindowsCodexPluginServersReadTheProfileCache(t *testing.T) {
	home := t.TempDir()
	codexHome := filepath.Join(home, ".codex")
	version := filepath.Join(codexHome, "plugins", "cache", "m", "tools", "1.0.0")
	for rel, body := range map[string]string{
		`.codex-plugin\plugin.json`: `{"name":"tools","mcpServers":"./.mcp.json"}`,
		`.mcp.json`:                 `{"mcpServers":{"cua_repl":{"command":"C:\\tools\\node_repl.exe"}}}`,
	} {
		path := filepath.Join(version, rel)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	servers, err := windowsCodexPluginServers(codexHome, home, []byte("[plugins.\"tools@m\"]\nenabled = true\n"))
	if err != nil || len(servers) != 1 || servers[0].Name != "cua_repl" || servers[0].SourceScope != "plugin" {
		t.Fatalf("servers = %+v, %v", servers, err)
	}

	linked := t.TempDir()
	if err := os.MkdirAll(filepath.Join(linked, ".codex"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(codexHome, "plugins"), filepath.Join(linked, ".codex", "plugins")); err != nil {
		t.Skipf("cannot create a link: %v", err)
	}
	if servers, err := windowsCodexPluginServers(filepath.Join(linked, ".codex"), linked, []byte("[plugins.\"tools@m\"]\nenabled = true\n")); err == nil {
		t.Fatalf("a plugin cache through a link was read: %+v", servers)
	}
}
