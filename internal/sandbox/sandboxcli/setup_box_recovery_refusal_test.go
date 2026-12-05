// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package sandboxcli

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/config/boxsetup"
	"github.com/defenseclaw/defenseclaw/internal/safefile"
	"github.com/defenseclaw/defenseclaw/internal/sandbox/sandboxapi"
	"github.com/defenseclaw/defenseclaw/internal/sandboxbackend"
)

func TestBoxSetupRecoveryRefusalHasFix(t *testing.T) {
	root := t.TempDir()
	if err := safefile.ProtectDirectory(root); err != nil {
		t.Fatal(err)
	}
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
	configPath := filepath.Join(root, "config.yaml")
	if err := os.WriteFile(configPath, []byte("config_version: 9\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	journalPath := filepath.Join(sandboxDir, ".box-setup-recovery.json")
	if err := os.WriteFile(journalPath, []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := safefile.ProtectFile(journalPath); err != nil {
		t.Fatal(err)
	}
	cfg := config.DefaultConfig()
	cfg.DataDir = dataDir
	a := &App{Cfg: cfg, ConfigPath: configPath, Backend: sandboxbackend.Box, GOOS: "windows", GOARCH: "amd64"}
	err := a.setupBox(context.Background(), SetupOptions{})
	var refusal *sandboxapi.BackendRefusal
	if !errors.As(err, &refusal) || refusal.What == "" || refusal.Why == "" || refusal.Fix == "" {
		t.Fatalf("recovery refusal has no actionable What/Why/Fix: %v", err)
	}
	if _, statErr := os.Lstat(journalPath); statErr != nil {
		t.Fatalf("refusal removed journal: %v", statErr)
	}
}

func TestBoxDiscardRecoveryRequiresBoxBackend(t *testing.T) {
	a := &App{Cfg: config.DefaultConfig(), Backend: sandboxbackend.OpenShell}
	if err := a.Setup(context.Background(), SetupOptions{DiscardRecovery: true}); err == nil ||
		!strings.Contains(err.Error(), "--backend box") {
		t.Fatalf("OpenShell accepted Box recovery discard: %v", err)
	}
}

func TestBoxSetupDiscardRecoveryPreservesLaterConfig(t *testing.T) {
	root := t.TempDir()
	if err := safefile.ProtectDirectory(root); err != nil {
		t.Fatal(err)
	}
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
	configPath := filepath.Join(root, "config.yaml")
	const later = "config_version: 9\nopenshell:\n  enabled: false\n"
	if err := os.WriteFile(configPath, []byte(later), 0o600); err != nil {
		t.Fatal(err)
	}
	journalPath := filepath.Join(sandboxDir, ".box-setup-recovery.json")
	if err := os.WriteFile(journalPath, []byte("{malformed journal}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := safefile.ProtectFile(journalPath); err != nil {
		t.Fatal(err)
	}
	cfg := config.DefaultConfig()
	cfg.DataDir = dataDir
	a := &App{Cfg: cfg, ConfigPath: configPath, Backend: sandboxbackend.Box, GOOS: "linux", GOARCH: "amd64",
		boxStage: func(context.Context, string, string, string) (string, error) {
			t.Fatal("discard attempted a download")
			return "", nil
		},
	}
	var output bytes.Buffer
	a.IO.Out = &output
	if err := os.WriteFile(configPath, []byte("config_version: 8\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := a.Setup(context.Background(), SetupOptions{DiscardRecovery: true}); err == nil {
		t.Fatal("discard accepted a config that cannot be prepared for Box")
	}
	if _, err := os.Lstat(journalPath); err != nil {
		t.Fatalf("invalid config caused journal removal: %v", err)
	}
	if err := os.WriteFile(configPath, []byte(later), 0o600); err != nil {
		t.Fatal(err)
	}
	before, err := os.Stat(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.Setup(context.Background(), SetupOptions{DiscardRecovery: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(journalPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("journal still present after explicit discard: %v", err)
	}
	archives, err := filepath.Glob(filepath.Join(sandboxDir, ".box-setup-recovery.discarded.*.json"))
	if err != nil || len(archives) != 1 {
		t.Fatalf("malformed recovery journal was not archived: count=%d err=%v", len(archives), err)
	}
	if !strings.Contains(output.String(), archives[0]) || !strings.Contains(output.String(), ".v9.bak") {
		t.Fatalf("discard did not tell the user where its archived source is: %q", output.String())
	}
	archived, err := os.ReadFile(archives[0])
	if err != nil || string(archived) != "{malformed journal}\n" {
		t.Fatalf("archive did not keep malformed journal bytes: %v", err)
	}
	archiveInfo, err := os.Lstat(archives[0])
	if err != nil || !archiveInfo.Mode().IsRegular() {
		t.Fatalf("journal archive is not a regular file: %v", err)
	}
	if err := safefile.ValidatePrivateFile(archives[0]); err != nil {
		t.Fatalf("journal archive is not private: %v", err)
	}
	pending, err := boxsetup.Pending(boxsetup.Input{ConfigPath: configPath, DataDir: dataDir})
	if err != nil || !pending {
		t.Fatalf("discard left Box runnable before reinstall: pending=%v err=%v", pending, err)
	}
	var refusal *sandboxapi.BackendRefusal
	if err := a.Run(context.Background(), RunOptions{Harness: "claude"}); !errors.As(err, &refusal) ||
		refusal.What != "this run" || refusal.Why != "Box setup needs a fresh installation after recovery was discarded" {
		t.Fatalf("run after discard = %v, want a setup refusal", err)
	}
	after, err := os.Stat(configPath)
	if err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(configPath)
	if err != nil || string(got) != later || !after.ModTime().Equal(before.ModTime()) {
		t.Fatalf("later config changed: read=%v bytes_equal=%v mtime_equal=%v", err,
			string(got) == later, after.ModTime().Equal(before.ModTime()))
	}
	stage := filepath.Join(sandboxDir, ".box-stage-after-discard")
	if err := os.Mkdir(stage, 0o700); err != nil {
		t.Fatal(err)
	}
	const binary = "pinned replacement"
	if err := os.WriteFile(filepath.Join(stage, "box"), []byte(binary), 0o700); err != nil {
		t.Fatal(err)
	}
	a.boxStage = func(context.Context, string, string, string) (string, error) { return stage, nil }
	a.boxPinnedFiles = func(string, string) (map[string]string, error) {
		return map[string]string{"box": fmt.Sprintf("%x", sha256.Sum256([]byte(binary)))}, nil
	}
	if err := a.Setup(context.Background(), SetupOptions{InstallOpenShell: true}); err != nil {
		t.Fatal(err)
	}
	pending, err = boxsetup.Pending(boxsetup.Input{ConfigPath: configPath, DataDir: dataDir})
	if err != nil || pending {
		t.Fatalf("successful reinstall left Box pending: pending=%v err=%v", pending, err)
	}
}

func TestBoxRunRestoresInterruptedSetupBeforePlatform(t *testing.T) {
	root := t.TempDir()
	if err := safefile.ProtectDirectory(root); err != nil {
		t.Fatal(err)
	}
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
	configPath := filepath.Join(root, "config.yaml")
	prior := []byte("config_version: 9\nopenshell:\n  enabled: false\n")
	if err := os.WriteFile(configPath, prior, 0o600); err != nil {
		t.Fatal(err)
	}
	stageDir := filepath.Join(sandboxDir, ".box-stage-interrupted")
	if err := os.Mkdir(stageDir, 0o700); err != nil {
		t.Fatal(err)
	}
	stagedBinary := filepath.Join(stageDir, "box")
	if err := os.WriteFile(stagedBinary, []byte("staged Box"), 0o700); err != nil {
		t.Fatal(err)
	}
	priorHash := sha256.Sum256(prior)
	candidateHash := sha256.Sum256([]byte("config_version: 10\nsandbox:\n  backend: box\n"))
	absent := map[string]any{"exists": false, "mode": os.FileMode(0), "bytes": []byte(nil)}
	absentAfter := map[string]any{"exists": false, "mode": os.FileMode(0), "sha256": ""}
	journal := map[string]any{
		"version": 4, "config_path": configPath, "config_sha256": fmt.Sprintf("%x", priorHash),
		"config": map[string]any{"exists": true, "mode": os.FileMode(0o600), "bytes": prior},
		"backup": absent, "record": absent, "generation": absent,
		"candidate":           map[string]any{"exists": true, "mode": os.FileMode(0o600), "sha256": fmt.Sprintf("%x", candidateHash)},
		"backup_after":        absentAfter,
		"record_after":        absentAfter,
		"generation_after":    map[string]any{"counter": 1, "previous_sha256": "", "reset": true},
		"stage_binary_sha256": syntheticBoxSetDigest(t, stagedBinary),
		"stage_manifest":      syntheticBoxManifest(t, stagedBinary),
		"prior_binary_sha256": "",
		"had_binary":          false, "stage_dir": stageDir,
		"discard_dir": filepath.Join(sandboxDir, ".box-setup-discard-00000000000000000000000000000003"),
		"extra":       []string(nil),
	}
	raw, err := json.Marshal(journal)
	if err != nil {
		t.Fatal(err)
	}
	journalPath := filepath.Join(sandboxDir, ".box-setup-recovery.json")
	if err := os.WriteFile(journalPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := safefile.ProtectFile(journalPath); err != nil {
		t.Fatal(err)
	}
	cfg := config.DefaultConfig()
	cfg.DataDir = dataDir
	a := &App{Cfg: cfg, ConfigPath: configPath, Backend: sandboxbackend.Box, GOOS: "windows", GOARCH: "amd64"}
	a.Getenv = func(string) string { return "" }
	a.defaults()
	err = a.Run(context.Background(), RunOptions{Harness: "claude"})
	var refusal *sandboxapi.BackendRefusal
	if !errors.As(err, &refusal) || refusal.What != "this run" || refusal.Fix == "" {
		t.Fatalf("Box run did not refuse after recovering setup: %v", err)
	}
	configAfter, readErr := os.ReadFile(configPath)
	if readErr != nil || !bytes.Equal(configAfter, prior) {
		t.Fatalf("Box run changed prior config: %v", readErr)
	}
	for _, path := range []string{journalPath, stageDir} {
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("Box run left recovered path %s: %v", path, err)
		}
	}
}

func TestBoxRunRefusesBadRecoveryBeforePlatform(t *testing.T) {
	root := t.TempDir()
	if err := safefile.ProtectDirectory(root); err != nil {
		t.Fatal(err)
	}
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
	configPath := filepath.Join(root, "config.yaml")
	if err := os.WriteFile(configPath, []byte("config_version: 9\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	journalPath := filepath.Join(sandboxDir, ".box-setup-recovery.json")
	if err := os.WriteFile(journalPath, []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := safefile.ProtectFile(journalPath); err != nil {
		t.Fatal(err)
	}
	cfg := config.DefaultConfig()
	cfg.DataDir = dataDir
	a := &App{Cfg: cfg, ConfigPath: configPath, Backend: sandboxbackend.Box, GOOS: "windows", GOARCH: "amd64"}
	a.Getenv = func(string) string { return "" }
	a.defaults()
	err := a.Run(context.Background(), RunOptions{Harness: "claude"})
	var refusal *sandboxapi.BackendRefusal
	if !errors.As(err, &refusal) || refusal.What != "this run" || refusal.Why == "" || refusal.Fix == "" {
		t.Fatalf("Box run bypassed recovery refusal: %v", err)
	}
	if _, statErr := os.Lstat(journalPath); statErr != nil {
		t.Fatalf("refused Box run removed journal: %v", statErr)
	}
}
