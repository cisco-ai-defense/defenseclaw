// Copyright 2026 Cisco Systems, Inc. and its affiliates
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/testenv"
)

func TestSandboxBoxConfigVersionShape(t *testing.T) {
	dataDir := t.TempDir()
	if err := os.Chmod(dataDir, 0o700); err != nil {
		t.Fatal(err)
	}
	binary := "/opt/box/bin/box"
	if runtime.GOOS == "windows" {
		binary = `C:\opt\box\bin\box`
	}
	box := "sandbox:\n  backend: box\n  box:\n    binary: " + binary + "\n    data_dir: " + dataDir + "\n    decision_log:\n      allows: true\n"
	v10 := []byte("config_version: 10\n" + box)
	if err := ValidateV8SchemaBytes("config.yaml", v10); err != nil {
		t.Fatalf("v10 Box schema: %v", err)
	}
	cfg, err := loadConfigSource("config.yaml", v10, false, false)
	if err != nil {
		t.Fatalf("v10 Box load: %v", err)
	}
	if cfg.Sandbox.Backend != "box" || cfg.Sandbox.Box.Binary != binary ||
		cfg.Sandbox.Box.DataDir != dataDir || !cfg.Sandbox.Box.DecisionLog.Allows {
		t.Fatalf("v10 Box config was not decoded: %+v", cfg.Sandbox.Box)
	}
	for _, raw := range [][]byte{
		[]byte("config_version: 9\n" + box),
		[]byte("config_version: 10\nsandbox:\n  backend: box\n  box:\n    unrecognized: true\n"),
	} {
		if err := ValidateV8SchemaBytes("config.yaml", raw); err == nil {
			t.Fatalf("unsupported Box source accepted: %s", raw)
		}
	}
	_, err = MigrateV10ToV9(context.Background(), MigrateV10Input{
		ConfigPath: filepath.Join(t.TempDir(), "config.yaml"), Source: v10, DryRun: true,
	})
	if err == nil || !strings.Contains(err.Error(), "sandbox.backend") {
		t.Fatalf("Box backend downgrade = %v, want named v10-only backend refusal", err)
	}
	_, err = MigrateV10ToV9(context.Background(), MigrateV10Input{
		ConfigPath: filepath.Join(t.TempDir(), "config.yaml"),
		Source:     []byte(strings.Replace(string(v10), "  backend: box\n", "", 1)), DryRun: true,
	})
	if err == nil || !strings.Contains(err.Error(), "sandbox.box") {
		t.Fatalf("Box key downgrade = %v, want named v10-only key refusal", err)
	}
}

func TestSandboxBoxDataDirRequiresPrivateSeparateDirectory(t *testing.T) {
	root := t.TempDir()
	dataRoot := filepath.Join(root, "data")
	if err := os.Mkdir(dataRoot, 0o700); err != nil {
		t.Fatal(err)
	}
	// A private directory owned by the test user even under an elevated
	// Windows token, beside the deliberately public one below.
	valid := testenv.PrivateDir(t, filepath.Join(root, "box-state"))
	check := func(path string) error {
		cfg := DefaultConfig()
		cfg.DataDir = dataRoot
		cfg.Sandbox.Box.DataDir = path
		return cfg.ValidateOpenShell()
	}
	if err := check(valid); err != nil {
		t.Fatalf("private Box data directory: %v", err)
	}
	public := filepath.Join(root, "public")
	if err := os.Mkdir(public, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(public, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := check(public); err == nil || !strings.Contains(err.Error(), "private directory") {
		t.Fatalf("public Box data directory: %v", err)
	}
	link := filepath.Join(root, "link")
	if err := os.Symlink(valid, link); err == nil {
		if err := check(link); err == nil || !strings.Contains(err.Error(), "symbolic link") {
			t.Fatalf("linked Box data directory: %v", err)
		}
		linkedParent := filepath.Join(root, "linked-parent")
		if err := os.Symlink(root, linkedParent); err != nil {
			t.Fatal(err)
		}
		if err := check(filepath.Join(linkedParent, "box-state")); err == nil || !strings.Contains(err.Error(), "symbolic link") {
			t.Fatalf("linked Box ancestor: %v", err)
		}
	}
	boxBin := filepath.Join(dataRoot, "sandbox", "box-bin")
	if err := os.MkdirAll(boxBin, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, dir := range []string{dataRoot, filepath.Join(dataRoot, "sandbox"), boxBin} {
		if err := check(dir); err == nil || !strings.Contains(err.Error(), "overlap the Box binary directory") {
			t.Fatalf("Box data directory %s overlaps binaries: %v", dir, err)
		}
	}
	alias := filepath.Join(root, "data-alias")
	if err := os.Symlink(dataRoot, alias); err == nil {
		cfg := DefaultConfig()
		cfg.DataDir = alias
		cfg.Sandbox.Box.DataDir = valid
		if err := cfg.ValidateOpenShell(); err != nil {
			t.Fatalf("private sibling through linked data root: %v", err)
		}
		cfg.Sandbox.Box.DataDir = boxBin
		if err := cfg.ValidateOpenShell(); err == nil || !strings.Contains(err.Error(), "overlap the Box binary directory") {
			t.Fatalf("Box state overlaps real binary root through data alias: %v", err)
		}
	}
}

func TestSandboxBoxConfigRejectsRelativePaths(t *testing.T) {
	for _, box := range []SandboxBoxConfig{
		{Binary: "box"}, {Binary: "/opt/../box"},
		{DataDir: "box-state"}, {DataDir: "/var/../box-state"},
	} {
		if err := (&SandboxConfig{Box: box}).Validate(); err == nil {
			t.Errorf("Box path %+v was accepted", box)
		}
	}
}

func TestBoxDataDirValidationRejectsRelativeAndUncleanPaths(t *testing.T) {
	unclean := t.TempDir() + string(filepath.Separator) + ".." + string(filepath.Separator) + "state"
	for _, dir := range []string{"box-state", unclean} {
		cfg := DefaultConfig()
		cfg.Sandbox.Box.DataDir = dir
		if err := cfg.validateBoxDataDir(); err == nil || !strings.Contains(err.Error(), "clean absolute path") {
			t.Fatalf("Box data directory %q = %v, want clean absolute path refusal", dir, err)
		}
	}
}
