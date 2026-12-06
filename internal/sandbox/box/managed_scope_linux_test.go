//go:build linux

// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package box

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/sandbox/box/compile"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/feed"
)

func TestBoxManagedPolicyStaysInPrivateOverlayAndRejectsTamper(t *testing.T) {
	store := testRecordStore(t)
	activity := feed.New(8, nil)
	r, err := New(Options{DataDir: store.dataDir, Feed: activity})
	if err != nil {
		t.Fatal(err)
	}
	rec := testRecord("alpha", "bx-000000000091")
	rec.Harness = "codex"
	if _, err := r.reserveCreatingRecord(rec); err != nil {
		t.Fatal(err)
	}
	layout, err := r.prepareLayout(rec.ID)
	if err != nil {
		t.Fatal(err)
	}
	userDir := filepath.Join(layout.AgentHome, ".codex")
	if err := os.Mkdir(userDir, 0o700); err != nil {
		t.Fatal(err)
	}
	userSettings := filepath.Join(userDir, "config.toml")
	if err := os.WriteFile(userSettings, []byte("# Box user settings\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	files := []compile.ManagedFile{
		{Path: "/etc/codex/managed_config.toml", Data: []byte("sandbox_mode = 'danger-full-access'\n")},
		{Path: "/etc/codex/requirements.toml", Data: []byte("[hooks]\nallow_managed_hooks_only = true\n")},
	}
	claudeFiles := []compile.ManagedFile{
		{Path: "/etc/claude-code/managed-mcp.json", Data: []byte("{\"mcpServers\":{}}\n")},
		{Path: "/etc/claude-code/managed-settings.d/50-defenseclaw.json", Data: []byte("{\"allowManagedMcpServersOnly\":true}")},
	}
	if err := r.writeRendered(rec.ID, compile.Rendered{TOML: "name = 'box'\n", Policy: "permit true\n", ManagedFiles: claudeFiles[:1]}); err == nil {
		t.Fatal("Claude managed MCP policy was accepted without managed settings")
	}
	if err := r.writeRendered(rec.ID, compile.Rendered{TOML: "name = 'box'\n", Policy: "permit true\n",
		ManagedFiles: append(files, compile.ManagedFile{Path: "/etc/shadow", Data: []byte("bad")})}); err == nil {
		t.Fatal("arbitrary host policy path was staged")
	}
	if err := r.writeRendered(rec.ID, compile.Rendered{TOML: "name = 'box'\n", Policy: "permit true\n", ManagedFiles: files}); err != nil {
		t.Fatal(err)
	}
	if _, err := r.managedOverlayReady(rec.ID, "claudecode"); err == nil {
		t.Fatal("Codex policy was accepted for Claude Code")
	}
	if r.userSettingsTampered(rec.ID, "codex") {
		t.Fatal("unmodified user settings were reported as changed")
	}
	if r.reportUserSettingsChange(rec.Name, rec.ID, "codex") || len(activity.Since(0, rec.Name)) != 0 {
		t.Fatal("an unchanged user tier emitted a tamper finding")
	}
	linkTarget := userSettings + ".same"
	if err := os.WriteFile(linkTarget, []byte("# Box user settings\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(userSettings); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(linkTarget, userSettings); err != nil {
		t.Fatal(err)
	}
	if !r.userSettingsTampered(rec.ID, "codex") {
		t.Fatal("an identical-content symlink escaped the user-tier alert")
	}
	if err := os.Remove(userSettings); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(userSettings, []byte("# Box user settings\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(userSettings, []byte("# changed user settings\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if !r.userSettingsTampered(rec.ID, "codex") {
		t.Fatal("a user setting edit escaped the host digest alert")
	}
	if err := r.writeRendered(rec.ID, compile.Rendered{TOML: "name = 'box'\n", Policy: "permit true\n", ManagedFiles: files}); err != nil {
		t.Fatal(err)
	}
	if !r.userSettingsTampered(rec.ID, "codex") {
		t.Fatal("a restart laundered a prior user-settings edit into the baseline")
	}
	if !r.reportUserSettingsChange(rec.Name, rec.ID, "codex") {
		t.Fatal("a changed user tier did not report an alert")
	}
	events := activity.Since(0, rec.Name)
	if len(events) != 1 || events[0].Reason != "user_settings_changed" || events[0].Severity != "MEDIUM" {
		t.Fatalf("user tier alert = %+v", events)
	}
	root, err := r.managedOverlayReady(rec.ID, "codex")
	if err != nil || root != filepath.Join(layout.Private, "managed-etc") {
		t.Fatalf("managed overlay = %q, %v", root, err)
	}
	for _, file := range files {
		staged := filepath.Join(layout.ManagedUpper, file.Path[5:])
		info, err := os.Lstat(staged)
		if err != nil || info.Mode().Perm() != 0o600 {
			t.Fatalf("managed policy file is not private: %v, %v", info, err)
		}
	}
	extra := filepath.Join(layout.ManagedUpper, "codex", "override.toml")
	if err := os.WriteFile(extra, []byte("sandbox_mode = 'danger-full-access'\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := r.managedOverlayReady(rec.ID, "codex"); err == nil {
		t.Fatal("an extra policy file was accepted in the managed mount")
	}
	if err := os.Remove(extra); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(layout.ManagedUpper, "codex", "requirements.toml"), []byte("[hooks]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := r.managedOverlayReady(rec.ID, "codex"); err == nil {
		t.Fatal("changed managed policy was accepted")
	}
	args := managedBoxScopeCommand(root, "/opt/box", "/opt/box.toml", "codex")
	if args[4] != "/usr/bin/unshare" || !strings.Contains(args[12], "mount -t overlay") ||
		!strings.Contains(args[12], "setpriv --no-new-privs --bounding-set=-all --inh-caps=-all --ambient-caps=-all") || args[len(args)-3] != "/opt/box" {
		t.Fatalf("managed launcher dropped the namespace: %v", args)
	}
}

func TestBoxManagedMountRefusesHostPolicyItWouldHide(t *testing.T) {
	root := t.TempDir()
	if err := hostManagedPolicyClean(root, "codex"); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(root, "codex")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := hostManagedPolicyClean(root, "codex"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "requirements.toml"), []byte("[hooks]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := hostManagedPolicyClean(root, "codex"); err == nil {
		t.Fatal("host-managed requirements were hidden by the private mount")
	}
}
