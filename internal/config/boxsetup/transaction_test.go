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

package boxsetup

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/config/internal/cfgtxn"
	"github.com/defenseclaw/defenseclaw/internal/safefile"
)

const sourceV9 = "config_version: 9\nopenshell:\n  enabled: false\n  pack: balanced\n"

func setupInput(t *testing.T, prior bool) Input {
	t.Helper()
	root := t.TempDir()
	if err := safefile.ProtectDirectory(root); err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(root, "config.yaml")
	dataDir := filepath.Join(root, "data")
	sandboxDir := filepath.Join(dataDir, "sandbox")
	if err := os.MkdirAll(sandboxDir, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{dataDir, sandboxDir} {
		if err := safefile.ProtectDirectory(path); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(configPath, []byte(sourceV9), 0o640); err != nil {
		t.Fatal(err)
	}
	stage := filepath.Join(sandboxDir, ".box-stage-test")
	if err := os.Mkdir(stage, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stage, "box"), []byte("new pinned Box"), 0o700); err != nil {
		t.Fatal(err)
	}
	if prior {
		for _, item := range []struct{ path, text string }{
			{configPath + config.ConfigV9BackupSuffix, "older backup"},
			{config.MigrationV10RecordPath(configPath), "older record"},
			{cfgtxn.GenerationPath(configPath), "older generation"},
		} {
			if err := os.WriteFile(item.path, []byte(item.text), 0o640); err != nil {
				t.Fatal(err)
			}
		}
		binaryDir := filepath.Join(sandboxDir, "box-bin")
		if err := os.Mkdir(binaryDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(binaryDir, "box"), []byte("old pinned Box"), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	return Input{ConfigPath: configPath, DataDir: dataDir, StageDir: stage,
		BinaryPath: filepath.Join(sandboxDir, "box-bin", "box"),
		StagePins:  map[string]string{"box": fmt.Sprintf("%x", sha256.Sum256([]byte("new pinned Box")))}}
}

func assertRestored(t *testing.T, in Input, prior bool, phase string) {
	t.Helper()
	raw, err := os.ReadFile(in.ConfigPath)
	if err != nil || !bytes.Equal(raw, []byte(sourceV9)) {
		t.Fatalf("config not restored: %q, %v", raw, err)
	}
	info, err := os.Stat(in.ConfigPath)
	if err != nil {
		t.Fatalf("config mode not restored: %v, %v", info, err)
	}
	if runtime.GOOS == "windows" {
		if err := safefile.ValidatePrivateFile(in.ConfigPath); err != nil {
			t.Fatalf("config DACL not private after restore: %v", err)
		}
	} else if info.Mode().Perm() != 0o640 {
		t.Fatalf("config mode not restored: %v", info.Mode().Perm())
	}
	for _, item := range []struct{ path, text string }{
		{in.ConfigPath + config.ConfigV9BackupSuffix, "older backup"},
		{config.MigrationV10RecordPath(in.ConfigPath), "older record"},
	} {
		raw, err := os.ReadFile(item.path)
		if prior {
			if err != nil || string(raw) != item.text {
				t.Fatalf("prior side file %s not restored: %q, %v", item.path, raw, err)
			}
			info, err := os.Stat(item.path)
			if err != nil {
				t.Fatalf("side file mode %s: %v, %v", item.path, info, err)
			}
			if runtime.GOOS == "windows" {
				if err := safefile.ValidatePrivateFile(item.path); err != nil {
					t.Fatalf("side file DACL %s: %v", item.path, err)
				}
			} else if info.Mode().Perm() != 0o640 {
				t.Fatalf("side file mode %s: %v", item.path, info.Mode().Perm())
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("new side file %s remains: %q, %v", item.path, raw, err)
		}
	}
	generationPath := cfgtxn.GenerationPath(in.ConfigPath)
	if phase == "config" || phase == "binary" {
		state, err := cfgtxn.ReadGenerationState(in.ConfigPath)
		if err != nil || state.Generation == 0 || state.ConfigSHA256 != cfgtxn.SHA256Hex([]byte(sourceV9)) ||
			state.Actor != "box-recovery" {
			t.Fatalf("recovery generation did not advance: %+v, %v", state, err)
		}
	} else if prior {
		raw, err := os.ReadFile(generationPath)
		if err != nil || string(raw) != "older generation" {
			t.Fatalf("prior generation changed before config commit: %q, %v", raw, err)
		}
	} else if _, err := os.Lstat(generationPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("generation appeared before config commit: %v", err)
	}
	binary := filepath.Join(in.DataDir, "sandbox", "box-bin", "box")
	raw, err = os.ReadFile(binary)
	if prior && (err != nil || string(raw) != "old pinned Box") {
		t.Fatalf("prior binary not restored: %q, %v", raw, err)
	}
	if !prior && !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("new binary remains: %q, %v", raw, err)
	}
	if _, err := os.Lstat(filepath.Join(in.DataDir, "sandbox", journalName)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("recovery journal remains: %v", err)
	}
}

func TestBoxSetupMigratesThenWritesKeys(t *testing.T) {
	in := setupInput(t, false)
	if err := Apply(context.Background(), in); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(in.ConfigPath)
	if err != nil || !bytes.Contains(raw, []byte("config_version: 10")) ||
		!bytes.Contains(raw, []byte("backend: box")) ||
		!bytes.Contains(raw, []byte("enabled: true")) || !bytes.Contains(raw, []byte(in.BinaryPath)) {
		t.Fatalf("Box setup config: %q, %v", raw, err)
	}
	backup, err := os.ReadFile(in.ConfigPath + config.ConfigV9BackupSuffix)
	if err != nil || string(backup) != sourceV9 {
		t.Fatalf("v9 backup: %q, %v", backup, err)
	}
	record, err := os.ReadFile(config.MigrationV10RecordPath(in.ConfigPath))
	if err != nil || !bytes.Contains(record, []byte(cfgtxn.SHA256Hex(raw))) {
		t.Fatalf("migration record does not bind final config: %q, %v", record, err)
	}
	installed, err := os.ReadFile(in.BinaryPath)
	if err != nil || string(installed) != "new pinned Box" {
		t.Fatalf("published binary: %q, %v", installed, err)
	}
	if _, err := config.MigrateV10ToV9(context.Background(), config.MigrateV10Input{ConfigPath: in.ConfigPath, DryRun: true}); err == nil || !strings.Contains(err.Error(), "sandbox.backend") {
		t.Fatalf("Box downgrade should require teardown: %v", err)
	}
}

func TestBoxSetupFailedWriteRestoresV9(t *testing.T) {
	for _, prior := range []bool{false, true} {
		for _, phase := range []string{"journal", "backup", "record", "config", "binary"} {
			t.Run(phase+map[bool]string{false: "-fresh", true: "-prior"}[prior], func(t *testing.T) {
				in := setupInput(t, prior)
				in.afterPhase = func(at string) error {
					if at == phase {
						return errors.New("injected setup failure")
					}
					return nil
				}
				if err := Apply(context.Background(), in); err == nil || !strings.Contains(err.Error(), "injected setup failure") {
					t.Fatalf("failure at %s: %v", phase, err)
				}
				assertRestored(t, in, prior, phase)
			})
		}
	}
}

func TestBoxSetupCrashRecovery(t *testing.T) {
	for _, prior := range []bool{false, true} {
		for _, phase := range []string{"journal", "backup", "record", "config", "binary"} {
			t.Run(phase+map[bool]string{false: "-fresh", true: "-prior"}[prior], func(t *testing.T) {
				in := setupInput(t, prior)
				var applyErr error
				in.afterPhase = func(at string) error {
					if at == phase {
						panic("simulated process loss")
					}
					return nil
				}
				func() {
					defer func() {
						if recover() == nil {
							t.Errorf("crash injection did not run: Apply returned %v", applyErr)
						}
					}()
					applyErr = Apply(context.Background(), in)
				}()
				if recovered, err := Recover(context.Background(), in); err != nil || !recovered {
					t.Fatalf("recovery after %s: %v", phase, err)
				}
				assertRestored(t, in, prior, phase)
			})
		}
	}
}

func TestBoxSetupRecoveryRestoresMidBinarySwap(t *testing.T) {
	in := setupInput(t, true)
	crashBoxSetupAfterConfig(t, in)
	sandboxDir := filepath.Join(in.DataDir, "sandbox")
	previousDir := filepath.Join(sandboxDir, ".box-setup-previous")
	if err := os.Rename(filepath.Dir(in.BinaryPath), previousDir); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(in.BinaryPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("mid-swap binary unexpectedly exists: %v", err)
	}
	recovered, err := Recover(context.Background(), in)
	if err != nil || !recovered {
		t.Fatalf("mid-swap recovery refused: recovered=%t err=%v", recovered, err)
	}
	assertRestored(t, in, true, "config")
	for _, path := range []string{previousDir, in.StageDir} {
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("mid-swap recovery left %s: %v", path, err)
		}
	}
}
