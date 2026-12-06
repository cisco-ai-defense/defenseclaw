// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/safefile"
)

func makeIncompleteBoxState(t *testing.T, dataDir string) {
	t.Helper()
	sandboxDir := filepath.Join(dataDir, "sandbox")
	boxRoot := filepath.Join(sandboxDir, "box")
	if err := os.MkdirAll(filepath.Join(boxRoot, "bx-000000000001"), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, dir := range []string{dataDir, sandboxDir, boxRoot} {
		if err := safefile.ProtectDirectory(dir); err != nil {
			t.Fatal(err)
		}
	}
}

func TestConfigMigrateTo9RefusesIncompleteBoxStateBeforeWriting(t *testing.T) {
	t.Setenv("DEFENSECLAW_DEPLOYMENT_MODE", "")
	t.Setenv("DEFENSECLAW_ENTERPRISE_PROFILE", "")
	dataDir := t.TempDir()
	t.Setenv("DEFENSECLAW_HOME", dataDir)
	path := filepath.Join(dataDir, "config.yaml")
	source := []byte("config_version: 10\ndata_dir: " + dataDir + "\nobservability: {}\n")
	if err := os.WriteFile(path, source, 0o600); err != nil {
		t.Fatal(err)
	}
	makeIncompleteBoxState(t, dataDir)
	previousPath, previousDataDir, previousTo, previousDry := configMigratePath, configMigrateDataDir, configMigrateTo, configMigrateDryRun
	t.Cleanup(func() {
		configMigratePath, configMigrateDataDir, configMigrateTo, configMigrateDryRun = previousPath, previousDataDir, previousTo, previousDry
	})
	configMigratePath, configMigrateDataDir, configMigrateTo, configMigrateDryRun = path, dataDir, config.ConfigVersionV9, false
	if err := configMigrateCmd.RunE(configMigrateCmd, nil); err == nil ||
		!strings.Contains(err.Error(), "incomplete Box state") {
		t.Fatalf("downgrade with an unrecorded Box tree = %v, want a refusal", err)
	}
	if got, err := os.ReadFile(path); err != nil || string(got) != string(source) {
		t.Fatalf("downgrade changed config: %v %q", err, got)
	}
}

func TestConfigMigrateTo9AllowsEmptyBoxState(t *testing.T) {
	t.Setenv("DEFENSECLAW_DEPLOYMENT_MODE", "")
	t.Setenv("DEFENSECLAW_ENTERPRISE_PROFILE", "")
	dataDir := t.TempDir()
	t.Setenv("DEFENSECLAW_HOME", dataDir)
	path := filepath.Join(dataDir, "config.yaml")
	source := []byte("config_version: 10\ndata_dir: " + dataDir + "\nobservability: {}\n")
	if err := os.WriteFile(path, source, 0o600); err != nil {
		t.Fatal(err)
	}
	previousPath, previousDataDir, previousTo, previousDry := configMigratePath, configMigrateDataDir, configMigrateTo, configMigrateDryRun
	t.Cleanup(func() {
		configMigratePath, configMigrateDataDir, configMigrateTo, configMigrateDryRun = previousPath, previousDataDir, previousTo, previousDry
	})
	configMigratePath, configMigrateDataDir, configMigrateTo, configMigrateDryRun = path, dataDir, config.ConfigVersionV9, false
	if err := configMigrateCmd.RunE(configMigrateCmd, nil); err != nil {
		t.Fatalf("empty Box state blocked downgrade: %v", err)
	}
	got, err := os.ReadFile(path)
	if err != nil || config.SourceConfigVersion(got) != config.ConfigVersionV9 {
		t.Fatalf("downgrade did not write version 9: %v %q", err, got)
	}
}

func TestConfigMigrateTo9AllowsTildeAndRelativeEmptyDataDirs(t *testing.T) {
	for _, value := range []string{"~/state", "relative-state"} {
		t.Run(value, func(t *testing.T) {
			t.Setenv("DEFENSECLAW_DEPLOYMENT_MODE", "")
			t.Setenv("DEFENSECLAW_ENTERPRISE_PROFILE", "")
			home := t.TempDir()
			t.Setenv("HOME", home)
			t.Setenv("DEFENSECLAW_HOME", home)
			path := filepath.Join(home, "config.yaml")
			source := []byte("config_version: 10\ndata_dir: " + value + "\nobservability: {}\n")
			if err := os.WriteFile(path, source, 0o600); err != nil {
				t.Fatal(err)
			}
			previousPath, previousDataDir, previousTo, previousDry := configMigratePath, configMigrateDataDir, configMigrateTo, configMigrateDryRun
			t.Cleanup(func() {
				configMigratePath, configMigrateDataDir, configMigrateTo, configMigrateDryRun = previousPath, previousDataDir, previousTo, previousDry
			})
			configMigratePath, configMigrateDataDir, configMigrateTo, configMigrateDryRun = path, "", config.ConfigVersionV9, false
			if err := configMigrateCmd.RunE(configMigrateCmd, nil); err != nil {
				t.Fatalf("empty Box state under %q blocked downgrade: %v", value, err)
			}
			got, err := os.ReadFile(path)
			if err != nil || config.SourceConfigVersion(got) != config.ConfigVersionV9 {
				t.Fatalf("downgrade did not write version 9: %v %q", err, got)
			}
		})
	}
}

func TestConfigMigrateTo9ChecksRuntimeRelativeDataDir(t *testing.T) {
	t.Setenv("DEFENSECLAW_DEPLOYMENT_MODE", "")
	t.Setenv("DEFENSECLAW_ENTERPRISE_PROFILE", "")
	t.Chdir(t.TempDir())
	configDir := t.TempDir()
	path := filepath.Join(configDir, "config.yaml")
	source := []byte("config_version: 10\ndata_dir: state\nobservability: {}\n")
	if err := os.WriteFile(path, source, 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := config.LoadRuntimeV8File(path)
	if err != nil {
		t.Fatal(err)
	}
	if !filepath.IsAbs(loaded.DataDir) {
		t.Fatalf("runtime data directory is not absolute: %q", loaded.DataDir)
	}
	makeIncompleteBoxState(t, loaded.DataDir)
	previousPath, previousDataDir, previousTo, previousDry := configMigratePath, configMigrateDataDir, configMigrateTo, configMigrateDryRun
	t.Cleanup(func() {
		configMigratePath, configMigrateDataDir, configMigrateTo, configMigrateDryRun = previousPath, previousDataDir, previousTo, previousDry
	})
	configMigratePath, configMigrateDataDir, configMigrateTo, configMigrateDryRun = path, "", config.ConfigVersionV9, false
	if err := configMigrateCmd.RunE(configMigrateCmd, nil); err == nil || !strings.Contains(err.Error(), "incomplete Box state") {
		t.Fatalf("downgrade missed a Box tree under the runtime data directory: %v", err)
	}
	if got, err := os.ReadFile(path); err != nil || string(got) != string(source) {
		t.Fatalf("downgrade changed config: %v %q", err, got)
	}
}
