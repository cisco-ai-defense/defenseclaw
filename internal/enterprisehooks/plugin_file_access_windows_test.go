// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

//go:build windows

package enterprisehooks

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/winpath"
)

// The enumerator reads a plugin file at its resolved path below the resolved
// plugin root, through a handle opened from the profile without following a
// link. A junction inside the plugin is read at its target; one out of the
// plugin, or a folder swapped for one after the reader resolved the path, is
// refused; a missing file is fs.ErrNotExist; a file over the limit fails.
func TestWindowsPluginFileAccessReadsOnlyBelowTheResolvedRoot(t *testing.T) {
	home := t.TempDir()
	outside := t.TempDir()
	plugin := filepath.Join(home, ".cursor", "plugins", "local", "kit")
	writeClaudeSpoolTestFile(t, filepath.Join(plugin, ".mcp.json"), `a`)
	writeClaudeSpoolTestFile(t, filepath.Join(plugin, "real", "x.json"), `b`)
	writeClaudeSpoolTestFile(t, filepath.Join(plugin, "swap", "z.json"), `c`)
	writeClaudeSpoolTestFile(t, filepath.Join(outside, "y.json"), `outside`)
	writeClaudeSpoolTestFile(t, filepath.Join(outside, "z.json"), `outside`)
	makeTestJunction(t, filepath.Join(plugin, "alias"), filepath.Join(plugin, "real"))
	makeTestJunction(t, filepath.Join(plugin, "out"), outside)
	access := windowsPluginFileAccess(home)

	read := func(rel string, limit int64) ([]byte, error) {
		return access.ReadFile(plugin, filepath.Join(plugin, rel), limit)
	}
	if data, err := read(".mcp.json", 16); err != nil || string(data) != "a" {
		t.Fatalf("plain file = %q, %v", data, err)
	}
	if data, err := read(`alias\x.json`, 16); err != nil || string(data) != "b" {
		t.Fatalf("file through a junction inside the plugin = %q, %v", data, err)
	}
	if data, err := read(`out\y.json`, 16); err == nil {
		t.Fatalf("file through a junction out of the plugin was read: %q", data)
	}
	if _, err := read("missing.json", 16); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("missing file: %v, want fs.ErrNotExist", err)
	}
	if data, err := read(".mcp.json", 0); err == nil {
		t.Fatalf("file over the limit was read: %q", data)
	}

	if _, err := access.EvalLinks(filepath.Join(plugin, "swap", "z.json")); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(filepath.Join(plugin, "swap")); err != nil {
		t.Fatal(err)
	}
	makeTestJunction(t, filepath.Join(plugin, "swap"), outside)
	if data, err := read(`swap\z.json`, 16); err == nil {
		t.Fatalf("file through a folder swapped for a junction was read: %q", data)
	}
}

// A profile reached through a junction above it (C:\Users, or a folder
// holding CODEX_HOME, moved to another volume) is still read: the resolved
// path is walked below the profile as spelled, compared by name whatever the
// case, and a junction inside the plugin out of it is still refused.
func TestWindowsPluginFileAccessReadsAProfileBelowAJunction(t *testing.T) {
	base := t.TempDir()
	realUsers := filepath.Join(base, "real-users")
	outside := filepath.Join(base, "outside")
	writeClaudeSpoolTestFile(t, filepath.Join(realUsers, "alice", ".cursor", "plugins", "local", "kit", ".mcp.json"), `a`)
	writeClaudeSpoolTestFile(t, filepath.Join(outside, "y.json"), `outside`)
	users := filepath.Join(base, "Users")
	makeTestJunction(t, users, realUsers)
	for _, home := range []string{filepath.Join(users, "alice"), filepath.Join(base, "USERS", "ALICE")} {
		plugin := filepath.Join(home, ".cursor", "plugins", "local", "kit")
		access := windowsPluginFileAccess(home)
		if data, err := access.ReadFile(plugin, filepath.Join(plugin, ".mcp.json"), 16); err != nil || string(data) != "a" {
			t.Fatalf("%s: plugin file below a junctioned profile = %q, %v", home, data, err)
		}
	}
	plugin := filepath.Join(users, "alice", ".cursor", "plugins", "local", "kit")
	makeTestJunction(t, filepath.Join(plugin, "out"), outside)
	access := windowsPluginFileAccess(filepath.Join(users, "alice"))
	if data, err := access.ReadFile(plugin, filepath.Join(plugin, "out", "y.json"), 16); err == nil {
		t.Fatalf("file through a junction out of the plugin was read: %q", data)
	}
}

// A plugin link to a share is refused from its target before anything opens
// it, so an account cannot make LocalSystem connect to a server, and the
// Cursor local plugin behind it publishes nothing.
func TestWindowsPluginFileAccessRefusesALinkToAShare(t *testing.T) {
	home := t.TempDir()
	local := filepath.Join(home, ".cursor", "plugins", "local")
	if err := os.MkdirAll(local, 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(local, "kit")
	if err := os.Symlink(`\\127.0.0.1\defenseclaw-test-share\kit`, link); err != nil {
		t.Skipf("cannot create a link: %v", err)
	}
	access := windowsPluginFileAccess(home)
	if _, err := access.EvalLinks(filepath.Join(link, ".mcp.json")); !errors.Is(err, winpath.ErrPathNotLocal) {
		t.Fatalf("link to a share resolved: %v, want winpath.ErrPathNotLocal", err)
	}
	if data, err := access.ReadFile(link, filepath.Join(link, ".mcp.json"), 16); !errors.Is(err, winpath.ErrPathNotLocal) {
		t.Fatalf("file through a link to a share = %q, %v; want winpath.ErrPathNotLocal", data, err)
	}
	if servers, err := windowsCursorPluginServers(home); len(servers) != 0 {
		t.Fatalf("a local plugin linked to a share was read: %+v, %v", servers, err)
	}
}
