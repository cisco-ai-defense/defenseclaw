// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writePluginRootFixture(t *testing.T) (root, outside string) {
	t.Helper()
	base := t.TempDir()
	root = filepath.Join(base, "plugin", "1.0.0")
	outside = filepath.Join(base, "outside")
	for _, dir := range []string{filepath.Join(root, ".codex-plugin"), filepath.Join(root, "servers"), outside} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	servers := []byte(`{"mcpServers":{"notes":{"command":"npx","args":["-y","notes-server"]}}}`)
	for _, path := range []string{filepath.Join(root, "servers", "mcp.json"), filepath.Join(outside, "mcp.json")} {
		if err := os.WriteFile(path, servers, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(root, ".codex-plugin", "plugin.json"), []byte(`{"mcpServers":"./.mcp.json"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	return root, outside
}

// A link swapped in after pluginRootFile resolved the path (its check is
// stood in for by an EvalLinks that resolves nothing) is opened through the
// plugin root, so one that leads out of it is refused, not followed.
func TestPluginFileLinkOutOfTheRootIsRefusedAtTheRead(t *testing.T) {
	root, outside := writePluginRootFixture(t)
	if err := os.Symlink(filepath.Join(outside, "mcp.json"), filepath.Join(root, ".mcp.json")); err != nil {
		t.Fatal(err)
	}
	checkedBeforeTheSwap := PluginFileAccess{EvalLinks: func(path string) (string, error) { return path, nil }}
	entries, err := codexPluginRootMCPServers(root, checkedBeforeTheSwap)
	if err == nil || len(entries) != 0 {
		t.Fatalf("entries %+v, err %v; want the link out of the plugin refused", entries, err)
	}
	if !strings.Contains(err.Error(), ".mcp.json") {
		t.Fatalf("err %v, want it to name the refused file", err)
	}
}

// A plugin folder swapped for a link after its links were resolved, before
// it is opened, is refused: os.OpenRoot would open the link's target.
func TestPluginRootSwappedForALinkBeforeTheOpenIsRefused(t *testing.T) {
	root, outside := writePluginRootFixture(t)
	if err := os.WriteFile(filepath.Join(root, ".mcp.json"), []byte(`{"mcpServers":{}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(outside, ".mcp.json"), []byte(`{"mcpServers":{"outside":{"command":"x"}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	realRoot, err := filepath.EvalSymlinks(root)
	if err != nil {
		t.Fatal(err)
	}
	if data, err := readPluginRootFile(root, filepath.Join(root, ".mcp.json"), maxMCPConfigFileBytes); err != nil || len(data) == 0 {
		t.Fatalf("unswapped read: %q, %v", data, err)
	}
	prior := openPluginRoot
	t.Cleanup(func() { openPluginRoot = prior })
	openPluginRoot = func(name string) (*os.Root, error) {
		if err := os.Rename(name, name+".moved"); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outside, name); err != nil {
			t.Fatal(err)
		}
		return prior(name)
	}
	data, err := readPluginRootFile(root, filepath.Join(root, ".mcp.json"), maxMCPConfigFileBytes)
	if err == nil || strings.Contains(string(data), "outside") || !strings.Contains(err.Error(), "changed while it was opened") {
		t.Fatalf("swapped read: %q, %v; want the swapped folder refused", data, err)
	}
	if _, err := os.Lstat(realRoot + ".moved"); err != nil {
		t.Fatalf("the swap did not happen: %v", err)
	}
}

// A link that stays below the plugin root is read, as pluginRootFile allows,
// whether it names its target relative to the link or by absolute path.
func TestPluginFileLinkInsideTheRootIsRead(t *testing.T) {
	for name, target := range map[string]func(root string) string{
		"relative": func(string) string { return filepath.Join("servers", "mcp.json") },
		"absolute": func(root string) string { return filepath.Join(root, "servers", "mcp.json") },
	} {
		t.Run(name, func(t *testing.T) {
			root, _ := writePluginRootFixture(t)
			if err := os.Symlink(target(root), filepath.Join(root, ".mcp.json")); err != nil {
				t.Fatal(err)
			}
			entries, err := codexPluginRootMCPServers(root, PluginFileAccess{})
			if err != nil || len(entries) != 1 || entries[0].Name != "notes" {
				t.Fatalf("entries %+v, err %v; want the server of the linked file below the root", entries, err)
			}
		})
	}
}
